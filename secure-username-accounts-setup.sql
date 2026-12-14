-- Grandmaster Chess: secure username/password accounts and username-based Admin grants
-- Run this in Supabase SQL Editor AFTER deploying the matching website update.
-- Players still enter only a chess username and password. The website creates a
-- private synthetic Auth email; it is not a real inbox and cannot receive email.

create table if not exists public.grandmaster_player_accounts (
  username_key text primary key,
  username text not null,
  user_id uuid not null unique references auth.users(id) on delete cascade,
  login_email text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Bind existing secure usernames to the real Auth UID, not a client-chosen label.
delete from public.grandmaster_usernames u
 using public.grandmaster_player_accounts a
 where u.player_uid = 'auth:' || a.user_id::text
   and u.username_key <> a.username_key;
insert into public.grandmaster_usernames(username_key, username, player_uid, updated_at)
select a.username_key, a.username, 'auth:' || a.user_id::text, now()
  from public.grandmaster_player_accounts a
on conflict (username_key) do update
  set username = excluded.username,
      player_uid = excluded.player_uid,
      updated_at = now();

alter table public.grandmaster_player_accounts enable row level security;
revoke all on public.grandmaster_player_accounts from public, anon, authenticated;

-- Called after Supabase Auth signup/sign-in. Identity comes only from auth.uid().
create or replace function public.register_grandmaster_player(p_username text)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_username text := btrim(regexp_replace(coalesce(p_username, ''), '^@+', ''));
  v_key text;
  v_email text;
  v_existing uuid;
begin
  if auth.uid() is null then raise exception 'Please sign in first.'; end if;
  if length(v_username) < 3 or length(v_username) > 18
     or v_username !~ '^[A-Za-z0-9_]+$' then
    raise exception 'Username must be 3–18 characters and use only letters, numbers, or underscores.';
  end if;
  v_key := lower(v_username);

  select email into v_email from auth.users where id = auth.uid();
  if v_email is null then raise exception 'Could not verify this account email.'; end if;

  select user_id into v_existing
    from public.grandmaster_player_accounts
    where username_key = v_key;
  if v_existing is not null and v_existing <> auth.uid() then
    raise exception 'That username is already taken. Please choose another one.';
  end if;

  -- A player can change their own username. A rename removes Admin privileges.
  if exists (
    select 1 from public.grandmaster_player_accounts
    where user_id = auth.uid() and username_key <> v_key
  ) then
    delete from public.grandmaster_admins where user_id = auth.uid();
    delete from public.grandmaster_usernames
      where player_uid = 'auth:' || auth.uid()::text;
  end if;

  delete from public.grandmaster_player_accounts
    where user_id = auth.uid() and username_key <> v_key;

  insert into public.grandmaster_player_accounts(username_key, username, user_id, login_email, updated_at)
  values (v_key, v_username, auth.uid(), v_email, now())
  on conflict (username_key) do update
    set username = excluded.username,
        login_email = excluded.login_email,
        updated_at = now()
    where public.grandmaster_player_accounts.user_id = auth.uid();

  if not found then raise exception 'That username is already taken.'; end if;

  -- Keep the legacy public-unique-name registry aligned with this verified UID.
  delete from public.grandmaster_usernames
    where player_uid = 'auth:' || auth.uid()::text and username_key <> v_key;
  insert into public.grandmaster_usernames(username_key, username, player_uid, updated_at)
  values (v_key, v_username, 'auth:' || auth.uid()::text, now())
  on conflict (username_key) do update
    set username = excluded.username,
        player_uid = excluded.player_uid,
        updated_at = now()
    where public.grandmaster_usernames.player_uid = excluded.player_uid
       or public.grandmaster_usernames.player_uid = 'account:' || v_key
       or public.grandmaster_usernames.player_uid = 'auth:' || auth.uid()::text;

  if not found then
    raise exception 'That username is already reserved. Please choose another one.';
  end if;
  return true;
end;
$$;

-- Public login lookup returns only the synthetic Auth alias, never a real email.
create or replace function public.lookup_grandmaster_login(p_username text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare v_email text;
begin
  select login_email into v_email
  from public.grandmaster_player_accounts
  where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  return v_email;
end;
$$;

create or replace function public.grant_grandmaster_admin_username(p_username text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare v_user_id uuid;
begin
  if not exists (select 1 from public.grandmaster_owners where user_id = auth.uid()) then
    raise exception 'Only the verified Owner can grant Admin access.';
  end if;
  select user_id into v_user_id from public.grandmaster_player_accounts
    where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  if v_user_id is null then
    raise exception 'No secure player account found for that username. Ask the player to sign in once using the updated website.';
  end if;
  insert into public.grandmaster_admins(user_id, granted_by)
  values (v_user_id, auth.uid())
  on conflict (user_id) do update set granted_by = excluded.granted_by, granted_at = now();
  return true;
end;
$$;

create or replace function public.revoke_grandmaster_admin_username(p_username text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare v_user_id uuid;
begin
  if not exists (select 1 from public.grandmaster_owners where user_id = auth.uid()) then
    raise exception 'Only the verified Owner can remove Admin access.';
  end if;
  select user_id into v_user_id from public.grandmaster_player_accounts
    where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  if v_user_id is null then raise exception 'No secure player account found for that username.'; end if;
  delete from public.grandmaster_admins where user_id = v_user_id;
  return true;
end;
$$;

revoke all on function public.register_grandmaster_player(text) from public, anon;
revoke all on function public.lookup_grandmaster_login(text) from public;
revoke all on function public.grant_grandmaster_admin_username(text) from public, anon;
revoke all on function public.revoke_grandmaster_admin_username(text) from public, anon;
grant execute on function public.register_grandmaster_player(text) to authenticated;
grant execute on function public.lookup_grandmaster_login(text) to anon, authenticated;
grant execute on function public.grant_grandmaster_admin_username(text) to authenticated;
grant execute on function public.revoke_grandmaster_admin_username(text) to authenticated;
