-- Grandmaster Chess: globally unique player usernames
create table if not exists public.grandmaster_usernames (
  username_key text primary key,
  username text not null,
  player_uid text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.grandmaster_usernames enable row level security;
revoke all on public.grandmaster_usernames from anon, authenticated;

create or replace function public.claim_grandmaster_username(
  p_username text,
  p_player_uid text
) returns boolean
language plpgsql
security definer
set search_path = public, auth
as $function$
declare
  v_username text := btrim(regexp_replace(coalesce(p_username, ''), '^@+', ''));
  v_key text;
  v_identity text;
  v_owner text;
  v_account_owner uuid;
begin
  if length(v_username) < 3 or length(v_username) > 18
     or v_username !~ '^[A-Za-z0-9_]+$' then
    raise exception 'Username must be 3–18 characters and use only letters, numbers, or underscores.';
  end if;

  v_key := lower(v_username);
  if auth.uid() is not null then
    v_identity := 'auth:' || auth.uid()::text;
  else
    v_identity := btrim(coalesce(p_player_uid, ''));
    if length(v_identity) < 8 or length(v_identity) > 160
       or v_identity ~* '^(auth|account):' then
      raise exception 'Guest player identity is invalid. Please reload and try again.';
    end if;
  end if;

  -- Secure account usernames are reserved to their actual Supabase user ID.
  if to_regclass('public.grandmaster_player_accounts') is not null then
    execute 'select user_id from public.grandmaster_player_accounts where username_key = $1'
      into v_account_owner using v_key;
    if v_account_owner is not null and v_account_owner is distinct from auth.uid() then
      raise exception 'That username belongs to a verified account.';
    end if;
  end if;

  select player_uid into v_owner
    from public.grandmaster_usernames
   where username_key = v_key
   for update;

  if v_owner is not null and v_owner <> v_identity then
    raise exception 'That username is already taken. Please choose another one.';
  end if;

  delete from public.grandmaster_usernames
   where player_uid = v_identity and username_key <> v_key;

  insert into public.grandmaster_usernames(username_key, username, player_uid, updated_at)
  values (v_key, v_username, v_identity, now())
  on conflict (username_key) do update
    set username = excluded.username, updated_at = now()
    where public.grandmaster_usernames.player_uid = excluded.player_uid;

  if not found then
    raise exception 'That username is already taken. Please choose another one.';
  end if;
  return true;
end;
$function$;

revoke all on function public.claim_grandmaster_username(text, text) from public;
grant execute on function public.claim_grandmaster_username(text, text) to anon, authenticated;
