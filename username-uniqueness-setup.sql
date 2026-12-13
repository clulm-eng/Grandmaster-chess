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
set search_path = public
as $$
declare
  v_username text := btrim(regexp_replace(coalesce(p_username, ''), '^@+', ''));
  v_key text;
  v_owner text;
begin
  if length(v_username) < 3 or length(v_username) > 18
     or v_username !~ '^[A-Za-z0-9_]+$' then
    raise exception 'Username must be 3–18 characters and use only letters, numbers, or underscores.';
  end if;
  if p_player_uid is null or length(btrim(p_player_uid)) < 8 or length(p_player_uid) > 160 then
    raise exception 'Player identity is invalid. Please reload and try again.';
  end if;
  v_key := lower(v_username);

  -- A player may rename their own account, but cannot take another player's name.
  select player_uid into v_owner
    from public.grandmaster_usernames
    where username_key = v_key
    for update;

  if v_owner is not null and v_owner <> p_player_uid then
    raise exception 'That username is already taken. Please choose another one.';
  end if;

  delete from public.grandmaster_usernames
    where player_uid = p_player_uid and username_key <> v_key;

  insert into public.grandmaster_usernames(username_key, username, player_uid, updated_at)
  values (v_key, v_username, p_player_uid, now())
  on conflict (username_key) do update
    set username = excluded.username, updated_at = now()
    where public.grandmaster_usernames.player_uid = excluded.player_uid;

  if not found then
    raise exception 'That username is already taken. Please choose another one.';
  end if;
  return true;
end;
$$;

revoke all on function public.claim_grandmaster_username(text, text) from public;
grant execute on function public.claim_grandmaster_username(text, text) to anon, authenticated;
