-- Grandmaster Chess cross-platform multiplayer setup
-- Run this entire script once in Supabase Dashboard > SQL Editor.

create table if not exists public.chess_rooms (
  room_code text primary key,
  white_player text not null,
  white_username text,
  black_player text,
  black_username text,
  fen text not null,
  san_history jsonb not null default '[]'::jsonb,
  room_type text not null default 'private',
  status text not null default 'waiting',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.chess_rooms add column if not exists white_username text;
alter table public.chess_rooms add column if not exists black_username text;
alter table public.chess_rooms add column if not exists san_history jsonb not null default '[]'::jsonb;
alter table public.chess_rooms add column if not exists room_type text not null default 'private';
alter table public.chess_rooms add column if not exists created_at timestamptz not null default now();
alter table public.chess_rooms add column if not exists updated_at timestamptz not null default now();

create unique index if not exists chess_rooms_room_code_unique on public.chess_rooms (room_code);
create index if not exists chess_rooms_matchmaking_idx
  on public.chess_rooms (room_type, status, created_at)
  where black_player is null;

alter table public.chess_rooms enable row level security;

drop policy if exists "Public can read chess rooms" on public.chess_rooms;
drop policy if exists "Public can create chess rooms" on public.chess_rooms;
drop policy if exists "Public can update chess rooms" on public.chess_rooms;

create policy "Public can read chess rooms"
  on public.chess_rooms for select
  to anon, authenticated
  using (true);

create policy "Public can create chess rooms"
  on public.chess_rooms for insert
  to anon, authenticated
  with check (true);

create policy "Public can update chess rooms"
  on public.chess_rooms for update
  to anon, authenticated
  using (true)
  with check (true);

grant usage on schema public to anon, authenticated;
grant select, insert, update on public.chess_rooms to anon, authenticated;

do $$
begin
  alter publication supabase_realtime add table public.chess_rooms;
exception
  when duplicate_object then null;
end $$;
