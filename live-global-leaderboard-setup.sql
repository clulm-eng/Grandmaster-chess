-- Grandmaster Chess: live global leaderboard and public player directory
-- Run this once in Supabase SQL Editor after deploying the matching website update.
-- Only public chess profile fields are exposed. Passwords, login aliases and email addresses are never exposed.

create table if not exists public.grandmaster_public_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  display_name text not null default 'Player',
  elo integer not null default 800 check (elo between 0 and 100000),
  peak_elo integer not null default 800 check (peak_elo between 0 and 100000),
  wins integer not null default 0 check (wins >= 0),
  losses integer not null default 0 check (losses >= 0),
  draws integer not null default 0 check (draws >= 0),
  last_seen timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.grandmaster_public_profiles enable row level security;
drop policy if exists "Public chess profiles are readable" on public.grandmaster_public_profiles;
create policy "Public chess profiles are readable"
  on public.grandmaster_public_profiles for select to anon, authenticated using (true);
revoke insert, update, delete, truncate, references, trigger on public.grandmaster_public_profiles from anon, authenticated;
grant select on public.grandmaster_public_profiles to anon, authenticated;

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
    greatest(0, least(coalesce(p_elo, 800), 100000)),
    greatest(greatest(0, least(coalesce(p_elo, 800), 100000)), least(coalesce(p_peak_elo, 800), 100000)),
    greatest(0, least(coalesce(p_wins, 0), 100000000)),
    greatest(0, least(coalesce(p_losses, 0), 100000000)),
    greatest(0, least(coalesce(p_draws, 0), 100000000)),
    now(), now()
  )
  on conflict (user_id) do update set
    username = excluded.username,
    display_name = excluded.display_name,
    elo = excluded.elo,
    peak_elo = greatest(public.grandmaster_public_profiles.peak_elo, excluded.peak_elo),
    wins = excluded.wins,
    losses = excluded.losses,
    draws = excluded.draws,
    last_seen = now(),
    updated_at = now();
  return true;
end;
$$;

create or replace function public.get_grandmaster_public_players()
returns table (
  username text,
  display_name text,
  elo integer,
  peak_elo integer,
  wins integer,
  losses integer,
  draws integer,
  last_seen timestamptz
)
language sql
stable
security definer
set search_path = public
as $$
  select p.username, p.display_name, p.elo, p.peak_elo,
         p.wins, p.losses, p.draws, p.last_seen
  from public.grandmaster_public_profiles p
  order by p.elo desc, p.peak_elo desc, p.username asc
  limit 500;
$$;

revoke all on function public.save_grandmaster_public_profile(text, integer, integer, integer, integer, integer) from public, anon;
revoke all on function public.get_grandmaster_public_players() from public;
grant execute on function public.save_grandmaster_public_profile(text, integer, integer, integer, integer, integer) to authenticated;
grant execute on function public.get_grandmaster_public_players() to anon, authenticated;

do $$
begin
  alter publication supabase_realtime add table public.grandmaster_public_profiles;
exception when duplicate_object then null;
when undefined_object then
  raise notice 'supabase_realtime publication was not found; leaderboard will still refresh automatically every 15 seconds.';
end $$;
