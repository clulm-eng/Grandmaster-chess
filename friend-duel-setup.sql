-- Grandmaster Chess: secure friend duel invitations
-- Run after multiplayer-setup.sql and friend-list-setup.sql.

create table if not exists public.grandmaster_duel_invites (
  id bigint generated always as identity primary key,
  sender_id uuid not null references auth.users(id) on delete cascade,
  recipient_id uuid not null references auth.users(id) on delete cascade,
  room_code text not null references public.chess_rooms(room_code) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','declined','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (sender_id <> recipient_id)
);
create index if not exists grandmaster_duel_invites_recipient_idx
  on public.grandmaster_duel_invites(recipient_id, status, created_at desc);
create index if not exists grandmaster_duel_invites_sender_idx
  on public.grandmaster_duel_invites(sender_id, status, created_at desc);
alter table public.grandmaster_duel_invites enable row level security;
revoke all on public.grandmaster_duel_invites from public, anon, authenticated;

create or replace function public.grandmaster_send_duel_invite(p_username text, p_room_code text)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_target uuid;
  v_room public.chess_rooms%rowtype;
begin
  if auth.uid() is null then raise exception 'Sign in to invite a friend to a duel.'; end if;
  perform public.expire_stale_chess_rooms();
  if exists (select 1 from public.grandmaster_player_bans where user_id = auth.uid()) then
    raise exception 'This chess account is banned from online play.';
  end if;

  select user_id into v_target
    from public.grandmaster_player_accounts
   where username_key = lower(btrim(regexp_replace(coalesce(p_username, ''), '^@+', '')));
  if v_target is null then raise exception 'Friend account not found.'; end if;
  if v_target = auth.uid() then raise exception 'You cannot challenge yourself.'; end if;
  if exists (select 1 from public.grandmaster_player_bans where user_id = v_target) then
    raise exception 'That player is not eligible to play.';
  end if;
  if exists (
    select 1 from public.chess_rooms r
     where r.status in ('waiting','playing')
       and (r.white_player=v_target::text or r.black_player=v_target::text)
  ) then
    raise exception 'That player is already in an active game.';
  end if;
  if not exists (
    select 1 from public.grandmaster_public_profiles p
     where p.user_id = v_target
       and p.last_seen >= now() - interval '2 minutes'
  ) then
    raise exception 'That player is offline. Offline players cannot be invited to a game.';
  end if;
  if not exists (
    select 1 from public.grandmaster_friends f
     where f.status = 'accepted'
       and ((f.requester_id = auth.uid() and f.addressee_id = v_target)
         or (f.requester_id = v_target and f.addressee_id = auth.uid()))
  ) then
    raise exception 'You can only challenge someone on your friends list.';
  end if;

  select * into v_room
    from public.chess_rooms
   where room_code = upper(btrim(p_room_code))
   for update;
  if not found
     or v_room.room_type <> 'friend'
     or v_room.white_player <> auth.uid()::text
     or v_room.status <> 'waiting'
     or v_room.black_player is not null
     or not public.is_grandmaster_room_identity(v_room.white_username) then
    raise exception 'Could not verify the duel room. Please try again.';
  end if;
  if exists (
    select 1 from public.chess_rooms r
     where r.room_code <> v_room.room_code
       and r.status in ('waiting','playing')
       and (r.white_player=auth.uid()::text or r.black_player=auth.uid()::text)
  ) then
    raise exception 'Finish your current game before sending another duel invite.';
  end if;

  update public.grandmaster_duel_invites
     set status = 'cancelled', updated_at = now()
   where sender_id = auth.uid()
     and recipient_id = v_target
     and status = 'pending';
  insert into public.grandmaster_duel_invites(sender_id, recipient_id, room_code)
    values (auth.uid(), v_target, v_room.room_code);
  return true;
end;
$$;

create or replace function public.grandmaster_get_duel_invites()
returns table (
  invite_id bigint,
  direction text,
  username text,
  display_name text,
  room_code text,
  created_at timestamptz
)
language sql stable security definer
set search_path = public, auth
as $$
  select i.id,
    case when i.recipient_id = auth.uid() then 'incoming' else 'outgoing' end,
    a.username,
    coalesce(p.display_name, a.username),
    i.room_code,
    i.created_at
  from public.grandmaster_duel_invites i
  join public.grandmaster_player_accounts a
    on a.user_id = case when i.recipient_id = auth.uid() then i.sender_id else i.recipient_id end
  left join public.grandmaster_public_profiles p on p.user_id = a.user_id
  where auth.uid() is not null
    and (i.sender_id = auth.uid() or i.recipient_id = auth.uid())
    and i.status = 'pending'
  order by i.created_at desc
  limit 30;
$$;

create or replace function public.grandmaster_accept_duel_invite(p_invite_id bigint)
returns text
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_invite public.grandmaster_duel_invites%rowtype;
  v_username text;
  v_sender_username text;
  v_room public.chess_rooms%rowtype;
begin
  if auth.uid() is null then raise exception 'Sign in to accept a duel.'; end if;
  perform public.expire_stale_chess_rooms();
  if exists (select 1 from public.grandmaster_player_bans where user_id = auth.uid()) then
    raise exception 'This chess account is banned from online play.';
  end if;
  if exists (
    select 1 from public.chess_rooms r
     where r.status in ('waiting','playing')
       and (r.white_player=auth.uid()::text or r.black_player=auth.uid()::text)
  ) then
    raise exception 'Finish your current game before accepting a duel.';
  end if;

  select * into v_invite
    from public.grandmaster_duel_invites
   where id = p_invite_id
     and recipient_id = auth.uid()
     and status = 'pending'
   for update;
  if not found then raise exception 'This duel invitation is no longer available.'; end if;

  if exists (select 1 from public.grandmaster_player_bans where user_id = v_invite.sender_id) then
    update public.grandmaster_duel_invites
       set status = 'cancelled', updated_at = now()
     where id = v_invite.id;
    return null;
  end if;

  select username into v_username
    from public.grandmaster_player_accounts where user_id = auth.uid();
  select username into v_sender_username
    from public.grandmaster_player_accounts where user_id = v_invite.sender_id;
  if v_username is null then raise exception 'Your secure chess account is not linked.'; end if;
  if v_sender_username is null then
    update public.grandmaster_duel_invites set status = 'cancelled', updated_at = now()
     where id = v_invite.id;
    return null;
  end if;

  if not exists (
    select 1 from public.grandmaster_public_profiles p
     where p.user_id = v_invite.sender_id
       and p.last_seen >= now() - interval '2 minutes'
  ) or exists (
    select 1 from public.chess_rooms r
     where r.room_code <> v_invite.room_code
       and r.status in ('waiting','playing')
       and (r.white_player=v_invite.sender_id::text or r.black_player=v_invite.sender_id::text)
  ) then
    update public.grandmaster_duel_invites set status = 'cancelled', updated_at = now()
     where id = v_invite.id;
    return null;
  end if;

  select * into v_room
    from public.chess_rooms
   where room_code = v_invite.room_code
   for update;
  if not found
     or v_room.room_type <> 'friend'
     or v_room.status <> 'waiting'
     or v_room.black_player is not null
     or v_room.white_player <> v_invite.sender_id::text
     or lower(btrim(coalesce(v_room.white_username, ''))) <> lower(v_sender_username) then
    update public.grandmaster_duel_invites set status = 'cancelled', updated_at = now()
     where id = v_invite.id;
    return null;
  end if;

  update public.chess_rooms
     set black_player = auth.uid()::text,
         black_username = v_username,
         status = 'playing',
         updated_at = now()
   where room_code = v_room.room_code;

  update public.grandmaster_duel_invites
     set status = 'accepted', updated_at = now()
   where id = v_invite.id;
  update public.grandmaster_duel_invites
     set status = 'cancelled', updated_at = now()
   where room_code = v_room.room_code
     and id <> v_invite.id
     and status = 'pending';

  return v_room.room_code;
end;
$$;

create or replace function public.grandmaster_decline_duel_invite(p_invite_id bigint)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
begin
  if auth.uid() is null then raise exception 'Sign in first.'; end if;
  update public.grandmaster_duel_invites
     set status = 'declined', updated_at = now()
   where id = p_invite_id
     and recipient_id = auth.uid()
     and status = 'pending';
  if not found then raise exception 'This duel invitation is no longer available.'; end if;
  return true;
end;
$$;

revoke all on function public.grandmaster_send_duel_invite(text,text) from public, anon;
revoke all on function public.grandmaster_get_duel_invites() from public, anon;
revoke all on function public.grandmaster_accept_duel_invite(bigint) from public, anon;
revoke all on function public.grandmaster_decline_duel_invite(bigint) from public, anon;
grant execute on function public.grandmaster_send_duel_invite(text,text) to authenticated;
grant execute on function public.grandmaster_get_duel_invites() to authenticated;
grant execute on function public.grandmaster_accept_duel_invite(bigint) to authenticated;
grant execute on function public.grandmaster_decline_duel_invite(bigint) to authenticated;

notify pgrst, 'reload schema';
