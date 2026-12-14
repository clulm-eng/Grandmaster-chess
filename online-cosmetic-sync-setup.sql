-- Grandmaster Chess: secure online piece-skin and avatar synchronization
-- Run after live-global-leaderboard-setup.sql and secure-username-accounts-setup.sql.

alter table public.grandmaster_public_profiles
  add column if not exists piece_style text not null default 'classic';
alter table public.grandmaster_public_profiles
  add column if not exists avatar_url text;

create table if not exists public.grandmaster_player_tags (
  username text not null,
  tag text not null,
  granted_by uuid references auth.users(id),
  granted_at timestamptz not null default now(),
  primary key (username, tag)
);
alter table public.grandmaster_player_tags enable row level security;
drop policy if exists "Public can read player tags" on public.grandmaster_player_tags;
drop policy if exists "Tags are publicly readable" on public.grandmaster_player_tags;
drop policy if exists "Player tags are publicly readable" on public.grandmaster_player_tags;
create policy "Player tags are publicly readable"
  on public.grandmaster_player_tags for select to anon, authenticated using (true);
revoke all privileges on table public.grandmaster_player_tags from public, anon, authenticated;
grant select on table public.grandmaster_player_tags to anon, authenticated;

-- Keep the public avatar bucket limited to the one JPEG each account owns.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avatars', 'avatars', true, 1048576, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update
  set public = true,
      file_size_limit = 1048576,
      allowed_mime_types = array['image/jpeg','image/png','image/webp'];

drop policy if exists "Users upload their own chess avatars" on storage.objects;
create policy "Users upload their own chess avatars"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and name = (auth.uid()::text || '/avatar.jpg')
  );

drop policy if exists "Users read their own chess avatars for replacement" on storage.objects;
create policy "Users read their own chess avatars for replacement"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'avatars'
    and name = (auth.uid()::text || '/avatar.jpg')
  );

drop policy if exists "Users update their own chess avatars" on storage.objects;
create policy "Users update their own chess avatars"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'avatars'
    and name = (auth.uid()::text || '/avatar.jpg')
  )
  with check (
    bucket_id = 'avatars'
    and name = (auth.uid()::text || '/avatar.jpg')
  );

drop policy if exists "Users delete their own chess avatars" on storage.objects;
create policy "Users delete their own chess avatars"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'avatars'
    and name = (auth.uid()::text || '/avatar.jpg')
  );

create or replace function public.set_grandmaster_piece_style(p_piece_style text)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_username text;
  v_style text;
  v_peak integer;
  v_required integer := 0;
  v_owner boolean;
  v_vip boolean;
  v_galaxy boolean;
begin
  if auth.uid() is null then
    raise exception 'Sign in to sync your chess piece skin.';
  end if;

  v_style := lower(coalesce(p_piece_style, 'classic'));
  if v_style not in (
    'classic','royal','neon','shadow','ice','ruby','emerald','amethyst',
    'galaxy','diamond','ember','ocean','toxic','crystal'
  ) then
    v_style := 'classic';
  end if;

  select username into v_username
    from public.grandmaster_player_accounts
   where user_id = auth.uid();
  if v_username is null then
    raise exception 'Your chess username is not linked to this account.';
  end if;

  select greatest(coalesce(peak_elo, 800), coalesce(elo, 800))
    into v_peak
    from public.grandmaster_public_profiles
   where user_id = auth.uid();
  v_peak := coalesce(v_peak, 800);

  v_owner := public.is_grandmaster_owner();
  v_vip := exists (
    select 1 from public.grandmaster_player_tags
     where username = lower(v_username) and upper(tag) = 'VIP'
  );
  v_galaxy := exists (
    select 1 from public.grandmaster_player_tags
     where username = lower(v_username) and upper(tag) = 'GALAXY PIECES'
  );

  if v_style = 'royal' and not (v_owner or v_vip) then
    raise exception 'Royal Gold pieces require Owner or VIP access.';
  elsif v_style = 'galaxy' and not (v_owner or v_galaxy) then
    raise exception 'Galaxy pieces require Owner or Galaxy Pieces access.';
  end if;

  v_required := case v_style
    when 'neon' then 500
    when 'shadow' then 700
    when 'ice' then 900
    when 'ruby' then 1100
    when 'emerald' then 1300
    when 'amethyst' then 1600
    when 'diamond' then 2000
    when 'ember' then 2300
    when 'ocean' then 2600
    when 'toxic' then 2900
    when 'crystal' then 3200
    else 0
  end;

  if v_peak < v_required then
    raise exception 'Reach % peak Elo to unlock this piece skin.', v_required;
  end if;

  update public.grandmaster_public_profiles
     set piece_style = v_style, updated_at = now()
   where user_id = auth.uid()
     and username = v_username;
  if not found then
    raise exception 'Your public chess profile is not ready yet. Sign in again and retry.';
  end if;

  return true;
end;
$$;

create or replace function public.set_grandmaster_avatar_url(p_avatar_url text)
returns void
language plpgsql
security definer
set search_path = public, auth, storage
as $$
declare
  v_url text := nullif(btrim(p_avatar_url), '');
  v_expected_url text;
begin
  if auth.uid() is null then
    raise exception 'You must be signed in to update your avatar.';
  end if;

  if v_url is not null then
    v_expected_url :=
      'https://kruhevnpstwjsjlwwpnx.supabase.co/storage/v1/object/public/avatars/'
      || auth.uid()::text || '/avatar.jpg';

    if split_part(v_url, '?', 1) <> v_expected_url
       or (position('?' in v_url) > 0 and v_url !~ '\?v=[0-9]+$') then
      raise exception 'Profile pictures must use your own uploaded chess avatar.';
    end if;

    if not exists (
      select 1 from storage.objects
       where bucket_id = 'avatars'
         and name = auth.uid()::text || '/avatar.jpg'
    ) then
      raise exception 'Upload your profile picture before saving it.';
    end if;
  end if;

  update public.grandmaster_public_profiles
     set avatar_url = v_url, updated_at = now()
   where user_id = auth.uid();
  if not found then
    raise exception 'Your public chess profile is not ready yet. Please try again.';
  end if;
end;
$$;

revoke all on function public.set_grandmaster_piece_style(text) from public, anon;
grant execute on function public.set_grandmaster_piece_style(text) to authenticated;
revoke all on function public.set_grandmaster_avatar_url(text) from public, anon;
grant execute on function public.set_grandmaster_avatar_url(text) to authenticated;

notify pgrst, 'reload schema';
