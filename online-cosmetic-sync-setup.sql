-- Grandmaster Chess: sync equipped piece skins to online opponents
-- Run once in the Supabase SQL Editor after deploying the website update.

alter table public.grandmaster_public_profiles
  add column if not exists piece_style text not null default 'classic';

create or replace function public.set_grandmaster_piece_style(p_piece_style text)
returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_username text;
  v_style text;
begin
  if auth.uid() is null then
    raise exception 'Sign in to sync your chess piece skin.';
  end if;

  v_style := lower(coalesce(p_piece_style, 'classic'));
  if v_style not in ('classic','royal','neon','shadow','ice','ruby','emerald','amethyst','galaxy','diamond') then
    v_style := 'classic';
  end if;

  select username into v_username
  from public.grandmaster_player_accounts
  where user_id = auth.uid();

  if v_username is null then
    raise exception 'Your chess username is not linked to this account.';
  end if;

  update public.grandmaster_public_profiles
  set piece_style = v_style, updated_at = now()
  where user_id = auth.uid() and username = v_username;

  if not found then
    raise exception 'Your public chess profile is not ready yet. Sign in again and retry.';
  end if;

  return true;
end;
$$;

revoke all on function public.set_grandmaster_piece_style(text) from public, anon;
grant execute on function public.set_grandmaster_piece_style(text) to authenticated;
