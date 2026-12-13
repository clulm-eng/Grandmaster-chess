-- Grandmaster Chess: secure friend requests and friend list
-- Run once in Supabase SQL Editor after deploying the matching website update.
-- Friend relationships use verified Supabase Auth IDs; usernames are lookup labels only.

create table if not exists public.grandmaster_friends (
  requester_id uuid not null references auth.users(id) on delete cascade,
  addressee_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','declined')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (requester_id, addressee_id),
  check (requester_id <> addressee_id)
);
create index if not exists grandmaster_friends_addressee_status_idx
  on public.grandmaster_friends(addressee_id, status);
create index if not exists grandmaster_friends_requester_status_idx
  on public.grandmaster_friends(requester_id, status);
alter table public.grandmaster_friends enable row level security;
revoke all on public.grandmaster_friends from public, anon, authenticated;

create or replace function public.grandmaster_send_friend_request(p_username text)
returns text
language plpgsql security definer
set search_path = public, auth
as $$
declare v_target uuid; v_key text;
begin
  if auth.uid() is null then raise exception 'Sign in to add friends.'; end if;
  v_key := lower(btrim(regexp_replace(coalesce(p_username,''), '^@+', '')));
  if v_key = '' then raise exception 'Enter a chess username.'; end if;
  select user_id into v_target from public.grandmaster_player_accounts where username_key = v_key;
  if v_target is null then raise exception 'No secure player account found for that username.'; end if;
  if v_target = auth.uid() then raise exception 'You cannot add yourself.'; end if;
  if exists (select 1 from public.grandmaster_friends
             where requester_id = v_target and addressee_id = auth.uid() and status = 'accepted') then
    return 'already_friends';
  end if;
  insert into public.grandmaster_friends(requester_id, addressee_id, status)
  values (auth.uid(), v_target, 'pending')
  on conflict (requester_id, addressee_id) do update
    set status = 'pending', updated_at = now()
    where public.grandmaster_friends.status = 'declined';
  if not found and exists (select 1 from public.grandmaster_friends
      where requester_id = auth.uid() and addressee_id = v_target and status = 'pending') then
    return 'request_pending';
  end if;
  return 'request_sent';
end;
$$;

create or replace function public.grandmaster_respond_friend_request(p_username text, p_accept boolean)
returns boolean
language plpgsql security definer
set search_path = public, auth
as $$
declare v_requester uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first.'; end if;
  select user_id into v_requester from public.grandmaster_player_accounts
    where username_key = lower(btrim(regexp_replace(coalesce(p_username,''), '^@+', '')));
  if v_requester is null then raise exception 'Friend request not found.'; end if;
  if p_accept then
    update public.grandmaster_friends set status = 'accepted', updated_at = now()
      where requester_id = v_requester and addressee_id = auth.uid() and status = 'pending';
  else
    update public.grandmaster_friends set status = 'declined', updated_at = now()
      where requester_id = v_requester and addressee_id = auth.uid() and status = 'pending';
  end if;
  if not found then raise exception 'That friend request is no longer pending.'; end if;
  return true;
end;
$$;

create or replace function public.grandmaster_remove_friend(p_username text)
returns boolean
language plpgsql security definer
set search_path = public, auth
as $$
declare v_friend uuid;
begin
  if auth.uid() is null then raise exception 'Sign in first.'; end if;
  select user_id into v_friend from public.grandmaster_player_accounts
    where username_key = lower(btrim(regexp_replace(coalesce(p_username,''), '^@+', '')));
  if v_friend is null then raise exception 'Friend not found.'; end if;
  delete from public.grandmaster_friends
    where status = 'accepted'
      and ((requester_id = auth.uid() and addressee_id = v_friend)
        or (requester_id = v_friend and addressee_id = auth.uid()));
  if not found then raise exception 'That player is not on your friend list.'; end if;
  return true;
end;
$$;

create or replace function public.grandmaster_get_friend_list()
returns table (
  relationship text,
  username text,
  display_name text,
  elo integer,
  last_seen timestamptz
)
language sql stable security definer
set search_path = public, auth
as $$
  select case
      when f.status = 'accepted' then 'friend'
      when f.addressee_id = auth.uid() then 'incoming'
      else 'outgoing'
    end,
    a.username,
    coalesce(p.display_name, a.username),
    coalesce(p.elo, 800),
    p.last_seen
  from public.grandmaster_friends f
  join public.grandmaster_player_accounts a
    on a.user_id = case when f.requester_id = auth.uid() then f.addressee_id else f.requester_id end
  left join public.grandmaster_public_profiles p on p.user_id = a.user_id
  where auth.uid() is not null
    and (f.requester_id = auth.uid() or f.addressee_id = auth.uid())
    and f.status in ('pending','accepted')
  order by case when f.status = 'accepted' then 0
                when f.addressee_id = auth.uid() then 1 else 2 end,
           a.username;
$$;

revoke all on function public.grandmaster_send_friend_request(text) from public, anon;
revoke all on function public.grandmaster_respond_friend_request(text, boolean) from public, anon;
revoke all on function public.grandmaster_remove_friend(text) from public, anon;
revoke all on function public.grandmaster_get_friend_list() from public, anon;
grant execute on function public.grandmaster_send_friend_request(text) to authenticated;
grant execute on function public.grandmaster_respond_friend_request(text, boolean) to authenticated;
grant execute on function public.grandmaster_remove_friend(text) to authenticated;
grant execute on function public.grandmaster_get_friend_list() to authenticated;
