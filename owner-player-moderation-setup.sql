-- Grandmaster Chess: Owner player moderation
-- Run once in Supabase SQL Editor after deploying the matching website update.

create table if not exists public.grandmaster_player_bans (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  banned_by uuid not null references auth.users(id),
  banned_at timestamptz not null default now()
);

alter table public.grandmaster_player_bans enable row level security;
revoke all on public.grandmaster_player_bans from public, anon, authenticated;

alter table public.chess_rooms
  add column if not exists kicked_player_id uuid;

create or replace function public.is_grandmaster_player_banned()
returns boolean
language sql
security definer
set search_path = public, auth
as $$
  select exists (
    select 1 from public.grandmaster_player_bans
    where user_id = auth.uid()
  );
$$;

create or replace function public.owner_moderate_grandmaster_player(
  p_username text,
  p_action text
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_uid uuid;
  v_username text;
  v_action text := lower(btrim(coalesce(p_action, '')));
  v_rooms integer := 0;
begin
  if auth.uid() is null or not exists (
    select 1 from public.grandmaster_owners where user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can moderate players.';
  end if;

  if v_action not in ('kick', 'ban', 'unban') then
    raise exception 'Choose kick, ban, or unban.';
  end if;

  select user_id, username into v_uid, v_username
  from public.grandmaster_player_accounts
  where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));

  if v_uid is null then
    raise exception 'No secure player account found for that username. Ask the player to sign in once.';
  end if;

  if v_uid = auth.uid() then
    raise exception 'You cannot kick or ban the Owner account.';
  end if;

  if v_action = 'ban' then
    insert into public.grandmaster_player_bans(user_id, username, banned_by, banned_at)
    values (v_uid, v_username, auth.uid(), now())
    on conflict (user_id) do update
      set username = excluded.username, banned_by = excluded.banned_by, banned_at = now();
    return jsonb_build_object('action', 'ban', 'message', '@' || v_username || ' is now banned.');
  elsif v_action = 'unban' then
    delete from public.grandmaster_player_bans where user_id = v_uid;
    return jsonb_build_object('action', 'unban', 'message', '@' || v_username || ' has been unbanned.');
  else
    update public.chess_rooms
      set status = 'finished',
          kicked_player_id = v_uid,
          updated_at = now()
      where status in ('waiting', 'playing')
        and (white_player = v_uid::text or black_player = v_uid::text);
    get diagnostics v_rooms = row_count;
    return jsonb_build_object(
      'action', 'kick',
      'message', case when v_rooms > 0
        then '@' || v_username || ' was kicked from ' || v_rooms::text || ' active online game(s).'
        else '@' || v_username || ' is not in an active online game.' end
    );
  end if;
end;
$$;

revoke all on function public.is_grandmaster_player_banned() from public, anon;
revoke all on function public.owner_moderate_grandmaster_player(text, text) from public, anon;
grant execute on function public.is_grandmaster_player_banned() to authenticated;
grant execute on function public.owner_moderate_grandmaster_player(text, text) to authenticated;
