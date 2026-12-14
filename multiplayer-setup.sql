-- Grandmaster Chess: secure cross-platform multiplayer setup
-- Run after secure-username-accounts-setup.sql, owner-player-moderation-setup.sql,
-- and live-global-leaderboard-setup.sql. Do not use the old public room policies.

create table if not exists public.chess_rooms (
  room_code text primary key,
  white_player text not null,
  white_username text not null,
  black_player text,
  black_username text,
  fen text not null,
  san_history jsonb not null default '[]'::jsonb,
  fen_history jsonb not null default '[]'::jsonb,
  room_type text not null default 'private',
  status text not null default 'waiting',
  result text,
  elo_applied boolean not null default false,
  gm_mods jsonb not null default '{}'::jsonb,
  kicked_player_id uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.chess_rooms add column if not exists white_username text;
alter table public.chess_rooms add column if not exists black_username text;
alter table public.chess_rooms add column if not exists san_history jsonb not null default '[]'::jsonb;
alter table public.chess_rooms add column if not exists fen_history jsonb not null default '[]'::jsonb;
alter table public.chess_rooms add column if not exists room_type text not null default 'private';
alter table public.chess_rooms add column if not exists status text not null default 'waiting';
alter table public.chess_rooms add column if not exists result text;
alter table public.chess_rooms add column if not exists elo_applied boolean not null default false;
alter table public.chess_rooms add column if not exists gm_mods jsonb not null default '{}'::jsonb;
alter table public.chess_rooms add column if not exists kicked_player_id uuid;
alter table public.chess_rooms add column if not exists created_at timestamptz not null default now();
alter table public.chess_rooms add column if not exists updated_at timestamptz not null default now();

create unique index if not exists chess_rooms_room_code_unique on public.chess_rooms(room_code);
create index if not exists chess_rooms_matchmaking_idx
  on public.chess_rooms(room_type, status, created_at desc)
  where black_player is null;
create index if not exists chess_rooms_live_updated_idx
  on public.chess_rooms(status, updated_at desc)
  where status = 'playing';

-- Close malformed legacy live rooms before applying identity/state constraints.
update public.chess_rooms
   set status = 'finished', updated_at = now()
 where status in ('waiting','playing')
   and (
     white_player is null
     or white_player !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     or (black_player is not null and black_player !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
   );

update public.chess_rooms
   set status = 'finished', updated_at = now()
 where status = 'waiting'
   and room_type <> 'bot'
   and (
     fen <> 'rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1'
     or fen_history <> jsonb_build_array('rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1')
     or san_history <> '[]'::jsonb
   );

-- Expire rooms only when all human participants have been offline for five minutes.
update public.chess_rooms r
   set status='finished', result=coalesce(r.result,'Abandoned - offline'), updated_at=now()
  from public.grandmaster_public_profiles wp
 where r.white_player=wp.user_id::text and r.status='waiting'
   and wp.last_seen < now()-interval '5 minutes' and not r.elo_applied;
update public.chess_rooms r
   set status='finished', result=coalesce(r.result,'Abandoned - offline'), updated_at=now()
  from public.grandmaster_public_profiles wp
 where r.white_player=wp.user_id::text and r.status='playing' and r.room_type='bot'
   and wp.last_seen < now()-interval '5 minutes' and not r.elo_applied;
update public.chess_rooms r
   set status='finished', result=coalesce(r.result,'Abandoned - offline'), updated_at=now()
  from public.grandmaster_public_profiles wp, public.grandmaster_public_profiles bp
 where r.white_player=wp.user_id::text and r.black_player=bp.user_id::text
   and r.status='playing' and r.room_type<>'bot'
   and wp.last_seen < now()-interval '5 minutes'
   and bp.last_seen < now()-interval '5 minutes' and not r.elo_applied;
update public.chess_rooms set status='finished',updated_at=now()
 where status in ('waiting','playing') and elo_applied;

alter table public.chess_rooms enable row level security;

drop policy if exists "Public can read chess rooms" on public.chess_rooms;
drop policy if exists "Public can create chess rooms" on public.chess_rooms;
drop policy if exists "Public can update chess rooms" on public.chess_rooms;
drop policy if exists "Players and Owner can read permitted rooms" on public.chess_rooms;
drop policy if exists "Players can create their own rooms" on public.chess_rooms;
drop policy if exists "Players can update their own rooms" on public.chess_rooms;

create policy "Players and Owner can read permitted rooms"
  on public.chess_rooms for select to authenticated
  using (
    white_player = (select auth.uid())::text
    or black_player = (select auth.uid())::text
    or (room_type in ('quick','bot') and status = 'playing')
    or public.is_grandmaster_owner()
  );

create or replace function public.is_grandmaster_room_identity(p_username text)
returns boolean
language sql
stable
security definer
set search_path = public, auth
as $$
  select auth.uid() is not null
     and exists (
       select 1 from public.grandmaster_player_accounts a
        where a.user_id = auth.uid()
          and a.username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')))
     );
$$;
revoke all on function public.is_grandmaster_room_identity(text) from public, anon;
grant execute on function public.is_grandmaster_room_identity(text) to authenticated;

create policy "Players can create their own rooms"
  on public.chess_rooms for insert to authenticated
  with check (
    white_player = (select auth.uid())::text
    and black_player is null
    and status = 'waiting'
    and not public.is_grandmaster_player_banned()
    and public.is_grandmaster_room_identity(white_username)
  );

create policy "Players can update their own rooms"
  on public.chess_rooms for update to authenticated
  using (
    (white_player = (select auth.uid())::text or black_player = (select auth.uid())::text)
    and status in ('waiting','playing')
    and not public.is_grandmaster_player_banned()
  )
  with check (
    (white_player = (select auth.uid())::text or black_player = (select auth.uid())::text)
    and status in ('waiting','playing','finished')
    and not public.is_grandmaster_player_banned()
  );

-- No anonymous room access, broad INSERT/UPDATE, TRUNCATE, or client-owned seats.
revoke all privileges on table public.chess_rooms from public, anon, authenticated;
grant select on table public.chess_rooms to authenticated;
grant insert (room_code, white_player, white_username, fen, san_history, fen_history, room_type, status)
  on table public.chess_rooms to authenticated;
grant update (fen, san_history, fen_history, status, updated_at)
  on table public.chess_rooms to authenticated;

do $$
begin
  if to_regclass('public.chess_queue') is not null then
    execute 'revoke all privileges on table public.chess_queue from public, anon, authenticated';
    execute 'drop policy if exists "Prototype queue access" on public.chess_queue';
  end if;
  if to_regclass('public.grandmaster_player_tags') is not null then
    execute 'revoke all privileges on table public.grandmaster_player_tags from public, anon, authenticated';
    execute 'grant select on table public.grandmaster_player_tags to anon, authenticated';
  end if;
  if to_regclass('public.grandmaster_public_profiles') is not null then
    execute 'revoke maintain on table public.grandmaster_public_profiles from public, anon, authenticated';
  end if;
end $$;

do $$
begin
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_valid_room_type') then
    alter table public.chess_rooms add constraint chess_rooms_valid_room_type
      check (room_type in ('quick','private','friend','bot'));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_valid_status') then
    alter table public.chess_rooms add constraint chess_rooms_valid_status
      check (status in ('waiting','playing','finished'));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_playing_requires_two_distinct_players') then
    alter table public.chess_rooms add constraint chess_rooms_playing_requires_two_distinct_players
      check (status <> 'playing' or room_type = 'bot' or
        (white_player is not null and black_player is not null and white_player <> black_player));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_waiting_room_has_no_black_player_or_result') then
    alter table public.chess_rooms add constraint chess_rooms_waiting_room_has_no_black_player_or_result
      check (status <> 'waiting' or
        (black_player is null and black_username is null and result is null and not elo_applied and gm_mods = '{}'::jsonb));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_active_players_are_auth_uuids') then
    alter table public.chess_rooms add constraint chess_rooms_active_players_are_auth_uuids
      check (status not in ('waiting','playing') or
        (white_player ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
         and (black_player is null or black_player ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_waiting_human_games_start_standard') then
    alter table public.chess_rooms add constraint chess_rooms_waiting_human_games_start_standard
      check (status <> 'waiting' or room_type = 'bot' or
        (fen = 'rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1'
         and fen_history = jsonb_build_array('rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1')
         and san_history = '[]'::jsonb));
  end if;
  if not exists (select 1 from pg_constraint where conrelid='public.chess_rooms'::regclass and conname='chess_rooms_live_bot_has_bot_identity') then
    alter table public.chess_rooms add constraint chess_rooms_live_bot_has_bot_identity
      check (status <> 'playing' or room_type <> 'bot' or
        (black_player is null and black_username = 'Grandmaster Bot'));
  end if;
end $$;

create or replace function public.prevent_finished_chess_room_reopen()
returns trigger
language plpgsql
set search_path = pg_catalog
as $$
begin
  if old.status = 'finished' and new.status <> 'finished' then
    raise exception 'Finished chess rooms cannot be reopened.';
  end if;
  return new;
end;
$$;
revoke all on function public.prevent_finished_chess_room_reopen() from public, anon, authenticated;
drop trigger if exists chess_rooms_prevent_finished_reopen on public.chess_rooms;
create trigger chess_rooms_prevent_finished_reopen
before update of status on public.chess_rooms
for each row execute function public.prevent_finished_chess_room_reopen();

create or replace function public.set_chess_rooms_updated_at()
returns trigger
language plpgsql
set search_path = pg_catalog
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;
revoke all on function public.set_chess_rooms_updated_at() from public, anon, authenticated;
drop trigger if exists chess_rooms_touch_updated_at on public.chess_rooms;
drop trigger if exists chess_rooms_set_updated_at on public.chess_rooms;
create trigger chess_rooms_touch_updated_at
before update on public.chess_rooms
for each row execute function public.set_chess_rooms_updated_at();

create or replace function public.expire_stale_chess_rooms()
returns integer
language plpgsql
security definer
set search_path = public, pg_catalog
as $function$
declare
  v_closed integer;
begin
  update public.chess_rooms r
     set status='finished',
         result=case when r.elo_applied then r.result else coalesce(r.result,'Abandoned - offline') end,
         updated_at=now()
   where r.status in ('waiting','playing')
     and (
       (r.status='waiting' and not exists (
          select 1 from public.grandmaster_public_profiles p
           where p.user_id::text=r.white_player
             and p.last_seen >= now()-interval '5 minutes'
       ))
       or (r.status='playing' and r.room_type='bot' and not exists (
          select 1 from public.grandmaster_public_profiles p
           where p.user_id::text=r.white_player
             and p.last_seen >= now()-interval '5 minutes'
       ))
       or (r.status='playing' and r.room_type<>'bot'
           and not exists (
             select 1 from public.grandmaster_public_profiles p
              where p.user_id::text=r.white_player
                and p.last_seen >= now()-interval '5 minutes'
           )
           and not exists (
             select 1 from public.grandmaster_public_profiles p
              where p.user_id::text=r.black_player
                and p.last_seen >= now()-interval '5 minutes'
           ))
       or r.elo_applied
     );
  get diagnostics v_closed = row_count;
  return v_closed;
end;
$function$;
revoke all on function public.expire_stale_chess_rooms() from public, anon, authenticated;

create or replace function public.enforce_one_active_chess_room_per_player()
returns trigger
language plpgsql
security definer
set search_path = public, pg_catalog
as $function$
declare
  v_user text;
begin
  if new.status not in ('waiting','playing') then return new; end if;
  if tg_op='UPDATE'
     and old.status in ('waiting','playing')
     and new.status=old.status
     and new.white_player is not distinct from old.white_player
     and new.black_player is not distinct from old.black_player then
    return new;
  end if;
  perform public.expire_stale_chess_rooms();
  for v_user in
    select distinct player_id
      from unnest(array[new.white_player,new.black_player]) as player_id
     where player_id is not null
     order by player_id
  loop
    perform pg_advisory_xact_lock(hashtextextended(v_user,0));
    if exists (
      select 1 from public.chess_rooms r
       where r.room_code is distinct from new.room_code
         and r.status in ('waiting','playing')
         and (r.white_player=v_user or r.black_player=v_user)
    ) then
      raise exception 'A player can only be in one active online game at a time. Finish or leave the other game first.';
    end if;
  end loop;
  return new;
end;
$function$;
revoke all on function public.enforce_one_active_chess_room_per_player() from public, anon, authenticated;
drop trigger if exists chess_rooms_one_active_game_per_player on public.chess_rooms;
create trigger chess_rooms_one_active_game_per_player
before insert or update of white_player,black_player,status on public.chess_rooms
for each row execute function public.enforce_one_active_chess_room_per_player();

create or replace function public.grandmaster_join_online_room(p_room_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_room public.chess_rooms%rowtype;
  v_username text;
begin
  if auth.uid() is null then raise exception 'Sign in before joining an online game.'; end if;
  perform public.expire_stale_chess_rooms();
  if public.is_grandmaster_player_banned() then raise exception 'This chess account is banned from online play.'; end if;
  if exists (select 1 from public.chess_rooms r where r.status in ('waiting','playing')
    and (r.white_player=auth.uid()::text or r.black_player=auth.uid()::text)) then
    raise exception 'You already have an active online game. Finish or leave it first.';
  end if;

  select username into v_username from public.grandmaster_player_accounts where user_id = auth.uid();
  if v_username is null then raise exception 'Your secure chess account is not linked.'; end if;

  select * into v_room from public.chess_rooms
   where room_code = upper(btrim(p_room_code))
   for update;
  if not found or v_room.room_type <> 'private'
     or v_room.status <> 'waiting' or v_room.black_player is not null then
    raise exception 'That private room is no longer available.';
  end if;
  if v_room.white_player = auth.uid()::text then raise exception 'You cannot join your own room.'; end if;
  if exists (select 1 from public.grandmaster_player_bans where user_id::text = v_room.white_player) then
    raise exception 'That host is not eligible to start an online game.';
  end if;
  if exists (select 1 from public.chess_rooms r where r.room_code <> v_room.room_code
    and r.status in ('waiting','playing')
    and (r.white_player=v_room.white_player or r.black_player=v_room.white_player)) then
    raise exception 'That host already has another active game.';
  end if;
  if not exists (
    select 1 from public.grandmaster_player_accounts a
     where a.user_id::text = v_room.white_player
       and a.username_key = lower(btrim(v_room.white_username))
  ) then
    raise exception 'The host account identity could not be verified.';
  end if;
  if not exists (
    select 1 from public.grandmaster_public_profiles p
     where p.user_id::text = v_room.white_player
       and p.last_seen >= now() - interval '2 minutes'
  ) then
    raise exception 'The host is offline. You cannot join this game.';
  end if;

  update public.chess_rooms
     set black_player = auth.uid()::text,
         black_username = v_username,
         status = 'playing',
         updated_at = now()
   where room_code = v_room.room_code
   returning * into v_room;
  return to_jsonb(v_room);
end;
$$;

create or replace function public.grandmaster_join_quick_match()
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_room public.chess_rooms%rowtype;
  v_username text;
begin
  if auth.uid() is null then raise exception 'Sign in before playing online.'; end if;
  perform public.expire_stale_chess_rooms();
  if public.is_grandmaster_player_banned() then raise exception 'This chess account is banned from online play.'; end if;
  if exists (select 1 from public.chess_rooms r where r.status in ('waiting','playing')
    and (r.white_player=auth.uid()::text or r.black_player=auth.uid()::text)) then
    raise exception 'You already have an active online game. Finish or leave it first.';
  end if;

  select username into v_username from public.grandmaster_player_accounts where user_id = auth.uid();
  if v_username is null then raise exception 'Your secure chess account is not linked.'; end if;

  select r.* into v_room
    from public.chess_rooms r
    join public.grandmaster_public_profiles p on p.user_id::text = r.white_player
    join public.grandmaster_player_accounts a
      on a.user_id::text = r.white_player
     and a.username_key = lower(btrim(r.white_username))
   where r.room_type = 'quick'
     and r.status = 'waiting'
     and r.black_player is null
     and r.white_player <> auth.uid()::text
     and p.last_seen >= now() - interval '2 minutes'
     and not exists (
       select 1 from public.grandmaster_player_bans b
        where b.user_id::text = r.white_player
     )
     and not exists (
       select 1 from public.chess_rooms active
        where active.room_code <> r.room_code
          and active.status in ('waiting','playing')
          and (active.white_player=r.white_player or active.black_player=r.white_player)
     )
   order by r.created_at desc
   limit 1
   for update of r skip locked;

  if not found then return null; end if;

  update public.chess_rooms
     set black_player = auth.uid()::text,
         black_username = v_username,
         status = 'playing',
         updated_at = now()
   where room_code = v_room.room_code
     and status = 'waiting'
     and black_player is null
   returning * into v_room;
  if not found then return null; end if;
  return to_jsonb(v_room);
end;
$$;

create or replace function public.set_grandmaster_room_mods(p_room_code text, p_mods jsonb)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $function$
declare
  v_owner_color text;
  v_rows integer;
  v_mods jsonb;
begin
  if auth.uid() is null or not (
    public.is_grandmaster_owner() or public.is_grandmaster_admin()
  ) then
    raise exception 'Owner or Admin permission required.';
  end if;
  if p_mods is null or jsonb_typeof(p_mods) <> 'object' then
    raise exception 'Invalid game mod settings.';
  end if;

  v_owner_color := p_mods->>'owner_color';
  if v_owner_color is null or v_owner_color not in ('w','b') then
    raise exception 'The online player side could not be verified.';
  end if;

  v_mods := jsonb_build_object(
    'enabled', true,
    'owner_color', v_owner_color,
    'godMode', coalesce((p_mods->>'godMode')::boolean, false),
    'freeMove', coalesce((p_mods->>'freeMove')::boolean, false),
    'doubleTurn', coalesce((p_mods->>'doubleTurn')::boolean, false),
    'royalShield', coalesce((p_mods->>'royalShield')::boolean, false),
    'freezeOpponent', coalesce((p_mods->>'freezeOpponent')::boolean, false),
    'instantPromotion', coalesce((p_mods->>'instantPromotion')::boolean, false)
  );

  update public.chess_rooms
     set gm_mods = v_mods, updated_at = now()
   where room_code = upper(btrim(p_room_code))
     and (
       (white_player = auth.uid()::text and v_owner_color = 'w')
       or (black_player = auth.uid()::text and v_owner_color = 'b')
     );

  get diagnostics v_rows = row_count;
  if v_rows = 0 then
    raise exception 'Your signed-in side does not match that online room.';
  end if;
  return true;
end;
$function$;

create or replace function public.grandmaster_start_bot_room(p_room_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_room public.chess_rooms%rowtype;
begin
  if auth.uid() is null then raise exception 'Sign in before publishing a live bot game.'; end if;
  perform public.expire_stale_chess_rooms();
  if public.is_grandmaster_player_banned() then raise exception 'This chess account is banned from online play.'; end if;
  if exists (select 1 from public.chess_rooms r where r.room_code <> upper(btrim(p_room_code))
    and r.status in ('waiting','playing')
    and (r.white_player=auth.uid()::text or r.black_player=auth.uid()::text)) then
    raise exception 'You already have an active online game. Finish or leave it first.';
  end if;

  select * into v_room from public.chess_rooms
   where room_code = upper(btrim(p_room_code))
   for update;
  if not found or v_room.room_type <> 'bot'
     or v_room.status <> 'waiting'
     or v_room.white_player <> auth.uid()::text
     or v_room.black_player is not null then
    raise exception 'This bot room cannot be started by this account.';
  end if;

  update public.chess_rooms
     set black_username = 'Grandmaster Bot',
         status = 'playing',
         updated_at = now()
   where room_code = v_room.room_code
   returning * into v_room;
  return to_jsonb(v_room);
end;
$$;

revoke all on function public.grandmaster_join_online_room(text) from public, anon;
revoke all on function public.grandmaster_join_quick_match() from public, anon;
revoke all on function public.set_grandmaster_room_mods(text, jsonb) from public, anon;
grant execute on function public.set_grandmaster_room_mods(text, jsonb) to authenticated;
revoke all on function public.grandmaster_start_bot_room(text) from public, anon;
grant execute on function public.grandmaster_join_online_room(text) to authenticated;
grant execute on function public.grandmaster_join_quick_match() to authenticated;
grant execute on function public.grandmaster_start_bot_room(text) to authenticated;

do $$
begin
  alter publication supabase_realtime add table public.chess_rooms;
exception when duplicate_object then null;
when undefined_object then
  raise notice 'supabase_realtime publication was not found; live rooms will still refresh by polling.';
end $$;

notify pgrst, 'reload schema';
