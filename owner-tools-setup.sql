-- Grandmaster Chess: Owner tags and activity tools
-- Run after admin-access-setup.sql, live-global-leaderboard-setup.sql,
-- multiplayer-setup.sql, and online-cosmetic-sync-setup.sql.

create table if not exists public.grandmaster_player_tags (
  username text not null,
  tag text not null,
  granted_by uuid references auth.users(id),
  granted_at timestamptz not null default now(),
  primary key (username, tag)
);
alter table public.grandmaster_player_tags
  add column if not exists granted_by uuid references auth.users(id);
alter table public.grandmaster_player_tags
  add column if not exists granted_at timestamptz not null default now();
alter table public.grandmaster_player_tags enable row level security;
drop policy if exists "Public can read player tags" on public.grandmaster_player_tags;
drop policy if exists "Tags are publicly readable" on public.grandmaster_player_tags;
drop policy if exists "Player tags are publicly readable" on public.grandmaster_player_tags;
create policy "Player tags are publicly readable"
  on public.grandmaster_player_tags for select to anon, authenticated using (true);
revoke all privileges on table public.grandmaster_player_tags from public, anon, authenticated;
grant select on table public.grandmaster_player_tags to anon, authenticated;

create or replace function public.grant_player_tag(p_username text, p_tag text)
returns void
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_username text := lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
begin
  if not public.is_grandmaster_owner() then
    raise exception 'Owner permission required';
  end if;
  if v_username = '' then
    raise exception 'Enter a username';
  end if;
  if p_tag is null or p_tag not in (
    'Founder', 'Beta Tester', 'Admin', 'GALAXY PIECES',
    'VIP', 'Dev', 'Mod', 'World Champ', 'Grandmaster', 'GRANDMASTER',
    'Stalemate', 'PWTO', 'BRONZE', 'TACTICIAN', 'STRATEGIST',
    'EXPERT', 'MASTER', 'CANDIDATE MASTER', 'INTERNATIONAL MASTER',
    'ELITE', 'LEGEND'
  ) then
    raise exception 'Invalid tag';
  end if;
  if p_tag = 'Founder' and not exists (
    select 1 from public.grandmaster_player_accounts a
     where a.username_key = v_username and a.user_id = auth.uid()
  ) then
    raise exception 'Founder is reserved for the Owner account.';
  end if;

  insert into public.grandmaster_player_tags(username, tag, granted_by)
  values (v_username, p_tag, auth.uid())
  on conflict (username, tag) do nothing;
end;
$$;

create or replace function public.remove_player_tag(p_username text, p_tag text)
returns void
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_key text := lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  v_tag text := upper(btrim(coalesce(p_tag, '')));
  v_target_is_owner boolean := false;
begin
  if not public.is_grandmaster_owner() then
    raise exception 'Owner permission required';
  end if;

  delete from public.grandmaster_player_tags
   where username = v_key
     and upper(tag) = v_tag;

  select exists (
    select 1
      from public.grandmaster_player_accounts a
      join public.grandmaster_owners o on o.user_id = a.user_id
     where a.username_key = v_key
  ) into v_target_is_owner;

  if not v_target_is_owner and v_tag = 'VIP' then
    update public.grandmaster_public_profiles
       set piece_style = 'classic', updated_at = now()
     where lower(username) = v_key and piece_style = 'royal';
  elsif not v_target_is_owner and v_tag = 'GALAXY PIECES' then
    update public.grandmaster_public_profiles
       set piece_style = 'classic', updated_at = now()
     where lower(username) = v_key and piece_style = 'galaxy';
  end if;
end;
$$;

create table if not exists public.grandmaster_owner_activity_log (
  id bigint generated always as identity primary key,
  actor_id uuid not null references auth.users(id),
  action text not null,
  target text not null default '',
  details text not null default '',
  created_at timestamptz not null default now()
);
alter table public.grandmaster_owner_activity_log enable row level security;
revoke all on public.grandmaster_owner_activity_log from public, anon, authenticated;
drop index if exists public.grandmaster_owner_activity_log_created_at_idx;
create index if not exists grandmaster_owner_activity_log_created_idx
  on public.grandmaster_owner_activity_log(created_at desc);

create or replace function public.owner_end_chess_room(p_room_code text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_room public.chess_rooms%rowtype;
begin
  if auth.uid() is null or not exists (
    select 1 from public.grandmaster_owners where user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can end games.';
  end if;

  update public.chess_rooms
     set status = 'finished',
         result = 'Owner ended game',
         updated_at = now()
   where room_code = btrim(coalesce(p_room_code, ''))
     and status in ('waiting', 'playing')
   returning * into v_room;
  if not found then
    raise exception 'That game is no longer active.';
  end if;

  insert into public.grandmaster_owner_activity_log(actor_id, action, target, details)
  values (
    auth.uid(), 'Ended game', v_room.room_code,
    'Ended active game: ' || coalesce(v_room.white_username, 'White')
      || ' vs ' || coalesce(v_room.black_username, 'Black')
  );
  return jsonb_build_object('room_code', v_room.room_code, 'status', v_room.status);
end;
$$;

create or replace function public.owner_get_activity_log(p_limit integer default 50)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_result jsonb;
begin
  if auth.uid() is null or not exists (
    select 1 from public.grandmaster_owners where user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can view the activity log.';
  end if;

  select coalesce(jsonb_agg(to_jsonb(x) order by x.created_at desc), '[]'::jsonb)
    into v_result
    from (
      select id, action, target, details, created_at
        from public.grandmaster_owner_activity_log
       order by created_at desc
       limit greatest(1, least(coalesce(p_limit, 50), 100))
    ) x;
  return v_result;
end;
$$;

revoke all on function public.grant_player_tag(text, text) from public, anon;
revoke all on function public.remove_player_tag(text, text) from public, anon;
revoke all on function public.owner_end_chess_room(text) from public, anon;
revoke all on function public.owner_get_activity_log(integer) from public, anon;
grant execute on function public.grant_player_tag(text, text) to authenticated;
grant execute on function public.remove_player_tag(text, text) to authenticated;
grant execute on function public.owner_end_chess_room(text) to authenticated;
grant execute on function public.owner_get_activity_log(integer) to authenticated;

notify pgrst, 'reload schema';
