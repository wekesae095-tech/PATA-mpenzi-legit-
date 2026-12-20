-- Pata Mpenzi Legit: Supabase schema
-- Run this once in Supabase SQL Editor. Row Level Security keeps each member's profile private.
create table if not exists public.member_profiles (
  member_id uuid primary key references auth.users(id) on delete cascade,
  display_name varchar(40) not null default '',
  age smallint,
  city varchar(40) not null default '',
  about varchar(240) not null default '',
  updated_at timestamptz not null default now(),
  constraint member_profiles_adult_age check (age is null or age between 18 and 99)
);
alter table public.member_profiles enable row level security;
drop policy if exists "Members can read own profile" on public.member_profiles;
create policy "Members can read own profile" on public.member_profiles
  for select to authenticated using (auth.uid() = member_id);
drop policy if exists "Members can create own profile" on public.member_profiles;
create policy "Members can create own profile" on public.member_profiles
  for insert to authenticated with check (auth.uid() = member_id);
drop policy if exists "Members can update own profile" on public.member_profiles;
create policy "Members can update own profile" on public.member_profiles
  for update to authenticated using (auth.uid() = member_id) with check (auth.uid() = member_id);
create or replace function public.set_member_profile_updated_at()
returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end;
$$;
drop trigger if exists member_profiles_updated_at on public.member_profiles;
create trigger member_profiles_updated_at before update on public.member_profiles
for each row execute function public.set_member_profile_updated_at();
