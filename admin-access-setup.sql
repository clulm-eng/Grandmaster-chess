-- Grandmaster Chess: secure email-based Admin access
-- Run this in Supabase SQL Editor after the website code is deployed.

-- The Owner account is a separate, UID-bound authority record.
create table if not exists public.grandmaster_owners (
  user_id uuid primary key references auth.users(id) on delete cascade,
  granted_at timestamptz not null default now()
);
alter table public.grandmaster_owners
  add column if not exists granted_at timestamptz not null default now();
alter table public.grandmaster_owners enable row level security;
revoke all on public.grandmaster_owners from public, anon, authenticated;

create or replace function public.is_grandmaster_owner()
returns boolean
language sql
security definer
set search_path = public, auth
as $function$
  select auth.uid() is not null
     and exists (select 1 from public.grandmaster_owners o where o.user_id = auth.uid());
$function$;
revoke all on function public.is_grandmaster_owner() from public, anon;
grant execute on function public.is_grandmaster_owner() to authenticated;

-- Seed the existing designated Owner Auth UID.
insert into public.grandmaster_owners(user_id)
values ('3f4c0f3d-2633-421d-902d-896ea925041d'::uuid)
on conflict (user_id) do nothing;

create table if not exists public.grandmaster_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  granted_by uuid not null references auth.users(id),
  granted_at timestamptz not null default now()
);

alter table public.grandmaster_admins enable row level security;
revoke all on public.grandmaster_admins from anon, authenticated;

create or replace function public.is_grandmaster_admin()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.grandmaster_admins a
    where a.user_id = auth.uid()
  );
$$;

create or replace function public.grant_grandmaster_admin(p_email text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  target_user_id uuid;
begin
  if not exists (
    select 1 from public.grandmaster_owners o
    where o.user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can grant Admin access.';
  end if;

  if p_email is null or length(trim(p_email)) = 0 then
    raise exception 'Enter an email address.';
  end if;

  select id into target_user_id
  from auth.users
  where lower(email) = lower(trim(p_email))
  limit 1;

  if target_user_id is null then
    raise exception 'No account found for that email. Ask them to create and confirm their account first.';
  end if;

  insert into public.grandmaster_admins(user_id, granted_by)
  values (target_user_id, auth.uid())
  on conflict (user_id) do update
    set granted_by = excluded.granted_by,
        granted_at = now();

  return true;
end;
$$;

create or replace function public.revoke_grandmaster_admin(p_email text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  target_user_id uuid;
begin
  if not exists (
    select 1 from public.grandmaster_owners o
    where o.user_id = auth.uid()
  ) then
    raise exception 'Only the verified Owner can remove Admin access.';
  end if;

  select id into target_user_id
  from auth.users
  where lower(email) = lower(trim(p_email))
  limit 1;

  if target_user_id is null then
    raise exception 'No account found for that email.';
  end if;

  delete from public.grandmaster_admins where user_id = target_user_id;
  return true;
end;
$$;

revoke all on function public.is_grandmaster_admin() from public, anon;
revoke all on function public.grant_grandmaster_admin(text) from public, anon;
revoke all on function public.revoke_grandmaster_admin(text) from public, anon;
grant execute on function public.is_grandmaster_admin() to authenticated;
grant execute on function public.grant_grandmaster_admin(text) to authenticated;
grant execute on function public.revoke_grandmaster_admin(text) to authenticated;

-- Grant Admin access to the designated Supabase Auth UID.
-- This mirrors the Owner UID-based authorization model.
insert into public.grandmaster_admins (user_id, granted_by)
values (
  '1042ea52-7c99-455f-b320-98f5f1d94807'::uuid,
  '3f4c0f3d-2633-421d-902d-896ea925041d'::uuid
)
on conflict (user_id) do update
set granted_by = excluded.granted_by,
    granted_at = now();
