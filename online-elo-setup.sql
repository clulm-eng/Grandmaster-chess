-- Grandmaster Chess: authoritative online Elo and Owner Elo controls
-- Run once in Supabase SQL Editor after the matching website update.

alter table public.chess_rooms
  add column if not exists result text,
  add column if not exists elo_applied boolean not null default false;

-- Players may publish their public display name/presence, but cannot overwrite
-- the server-calculated online rating or online game record.
create or replace function public.save_grandmaster_public_profile(
  p_display_name text,
  p_elo integer,
  p_peak_elo integer,
  p_wins integer,
  p_losses integer,
  p_draws integer
)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_username text;
begin
  if auth.uid() is null then raise exception 'Sign in to publish your chess profile.'; end if;
  select username into v_username
    from public.grandmaster_player_accounts
    where user_id = auth.uid();
  if v_username is null then raise exception 'Link your chess username by signing in again.'; end if;

  insert into public.grandmaster_public_profiles
    (user_id, username, display_name, elo, peak_elo, wins, losses, draws, last_seen, updated_at)
  values (
    auth.uid(), v_username,
    left(coalesce(nullif(btrim(p_display_name), ''), v_username), 24),
    800, 800, 0, 0, 0, now(), now()
  )
  on conflict (user_id) do update set
    username = excluded.username,
    display_name = excluded.display_name,
    last_seen = now(),
    updated_at = now();
  return true;
end;
$$;

create or replace function public.finish_grandmaster_online_game(
  p_room_code text,
  p_result text
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_room public.chess_rooms%rowtype;
  v_white_id uuid;
  v_black_id uuid;
  v_white_elo integer;
  v_black_elo integer;
  v_white_new integer;
  v_black_new integer;
  v_white_score numeric;
  v_black_score numeric;
  v_white_delta integer;
  v_black_delta integer;
  v_white_name text;
  v_black_name text;
begin
  if auth.uid() is null then raise exception 'Sign in before submitting an online result.'; end if;
  if p_result not in ('white_win', 'black_win', 'draw') then
    raise exception 'Invalid game result.';
  end if;

  select * into v_room
    from public.chess_rooms
    where room_code = upper(btrim(p_room_code))
    for update;
  if not found then raise exception 'Online room not found.'; end if;
  if v_room.black_player is null or v_room.black_username is null then
    raise exception 'Both players must join before a rated result can be recorded.';
  end if;

  select user_id, username into v_white_id, v_white_name
    from public.grandmaster_player_accounts
    where username_key = lower(btrim(v_room.white_username));
  select user_id, username into v_black_id, v_black_name
    from public.grandmaster_player_accounts
    where username_key = lower(btrim(v_room.black_username));
  if v_white_id is null or v_black_id is null then
    raise exception 'Both players must sign in to secure chess accounts for rated online play.';
  end if;
  if v_room.white_player <> v_white_id::text or v_room.black_player <> v_black_id::text then
    raise exception 'This room is not linked to both verified player accounts. Create a new online match.';
  end if;
  if auth.uid() not in (v_white_id, v_black_id) then
    raise exception 'Only a player in this room can submit its result.';
  end if;

  if v_room.elo_applied then
    select elo into v_white_elo from public.grandmaster_public_profiles where user_id = v_white_id;
    select elo into v_black_elo from public.grandmaster_public_profiles where user_id = v_black_id;
    return jsonb_build_object('already_applied', true, 'white_elo', v_white_elo, 'black_elo', v_black_elo);
  end if;

  insert into public.grandmaster_public_profiles(user_id, username, display_name)
  values (v_white_id, v_white_name, v_white_name), (v_black_id, v_black_name, v_black_name)
  on conflict (user_id) do nothing;

  select elo into v_white_elo from public.grandmaster_public_profiles where user_id = v_white_id for update;
  select elo into v_black_elo from public.grandmaster_public_profiles where user_id = v_black_id for update;
  v_white_elo := coalesce(v_white_elo, 800);
  v_black_elo := coalesce(v_black_elo, 800);

  if p_result = 'white_win' then v_white_score := 1; v_black_score := 0;
  elsif p_result = 'black_win' then v_white_score := 0; v_black_score := 1;
  else v_white_score := 0.5; v_black_score := 0.5;
  end if;

  v_white_delta := round(32 * (v_white_score - (1 / (1 + power(10::numeric, (v_black_elo - v_white_elo)::numeric / 400))))::numeric)::integer;
  v_black_delta := round(32 * (v_black_score - (1 / (1 + power(10::numeric, (v_white_elo - v_black_elo)::numeric / 400))))::numeric)::integer;
  v_white_new := greatest(100, v_white_elo + v_white_delta);
  v_black_new := greatest(100, v_black_elo + v_black_delta);

  update public.grandmaster_public_profiles
    set elo = v_white_new,
        peak_elo = greatest(peak_elo, v_white_new),
        wins = wins + case when v_white_score = 1 then 1 else 0 end,
        losses = losses + case when v_white_score = 0 then 1 else 0 end,
        draws = draws + case when v_white_score = 0.5 then 1 else 0 end,
        updated_at = now()
    where user_id = v_white_id;

  update public.grandmaster_public_profiles
    set elo = v_black_new,
        peak_elo = greatest(peak_elo, v_black_new),
        wins = wins + case when v_black_score = 1 then 1 else 0 end,
        losses = losses + case when v_black_score = 0 then 1 else 0 end,
        draws = draws + case when v_black_score = 0.5 then 1 else 0 end,
        updated_at = now()
    where user_id = v_black_id;

  update public.chess_rooms
    set result = p_result, elo_applied = true, status = 'finished', updated_at = now()
    where room_code = v_room.room_code;

  return jsonb_build_object(
    'already_applied', false,
    'white_username', v_white_name, 'black_username', v_black_name,
    'white_elo', v_white_new, 'black_elo', v_black_new,
    'white_delta', v_white_new - v_white_elo, 'black_delta', v_black_new - v_black_elo
  );
end;
$$;

create or replace function public.owner_set_grandmaster_player_elo(
  p_username text,
  p_elo integer
)
returns integer
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_uid uuid;
  v_name text;
  v_elo integer;
begin
  if auth.uid() is null or not exists (
    select 1 from public.grandmaster_owners where user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can customize player Elo.';
  end if;
  if p_elo is null or p_elo < 100 or p_elo > 100000 then
    raise exception 'Elo must be between 100 and 100000.';
  end if;

  select user_id, username into v_uid, v_name
    from public.grandmaster_player_accounts
    where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  if v_uid is null then raise exception 'No secure player account found for that username.'; end if;

  insert into public.grandmaster_public_profiles(user_id, username, display_name, elo, peak_elo)
  values (v_uid, v_name, v_name, p_elo, greatest(800, p_elo))
  on conflict (user_id) do update set
    username = excluded.username,
    elo = excluded.elo,
    peak_elo = greatest(public.grandmaster_public_profiles.peak_elo, excluded.elo),
    updated_at = now();

  select elo into v_elo from public.grandmaster_public_profiles where user_id = v_uid;
  return v_elo;
end;
$$;

revoke all on function public.finish_grandmaster_online_game(text, text) from public, anon;
revoke all on function public.owner_set_grandmaster_player_elo(text, integer) from public, anon;
grant execute on function public.finish_grandmaster_online_game(text, text) to authenticated;
grant execute on function public.owner_set_grandmaster_player_elo(text, integer) to authenticated;
