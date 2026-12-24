-- Pata Mpenzi Legit ❤️ — production foundation for Supabase
-- Apply in Supabase SQL Editor. Re-runnable migration; never exposes auth credentials.
create extension if not exists pgcrypto;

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
drop policy if exists "Profiles visible to signed-in adults" on public.member_profiles;
create policy "Profiles visible to signed-in adults" on public.member_profiles
 for select to authenticated using (age is null or age >= 18);
drop policy if exists "Members create own profile" on public.member_profiles;
create policy "Members create own profile" on public.member_profiles
 for insert to authenticated with check (auth.uid() = member_id);
drop policy if exists "Members update own profile" on public.member_profiles;
create policy "Members update own profile" on public.member_profiles
 for update to authenticated using (auth.uid() = member_id) with check (auth.uid() = member_id);

create table if not exists public.member_likes (
 id bigint generated always as identity primary key,
 from_member uuid not null references auth.users(id) on delete cascade,
 to_member uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(),
 unique(from_member,to_member),
 check(from_member <> to_member)
);
create index if not exists member_likes_to_idx on public.member_likes(to_member);
alter table public.member_likes enable row level security;
drop policy if exists "Members read likes involving themselves" on public.member_likes;
create policy "Members read likes involving themselves" on public.member_likes
 for select to authenticated using (auth.uid() = from_member or auth.uid() = to_member);
drop policy if exists "Members create own likes" on public.member_likes;
create policy "Members create own likes" on public.member_likes
 for insert to authenticated with check (auth.uid() = from_member);
drop policy if exists "Members remove own likes" on public.member_likes;
create policy "Members remove own likes" on public.member_likes
 for delete to authenticated using (auth.uid() = from_member);

create table if not exists public.member_blocks (
 blocker_id uuid not null references auth.users(id) on delete cascade,
 blocked_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(),
 primary key(blocker_id,blocked_id),
 check(blocker_id <> blocked_id)
);
alter table public.member_blocks enable row level security;
drop policy if exists "Members see own blocks" on public.member_blocks;
create policy "Members see own blocks" on public.member_blocks
 for select to authenticated using (auth.uid() = blocker_id);
drop policy if exists "Members create own blocks" on public.member_blocks;
create policy "Members create own blocks" on public.member_blocks
 for insert to authenticated with check (auth.uid() = blocker_id);
drop policy if exists "Members remove own blocks" on public.member_blocks;
create policy "Members remove own blocks" on public.member_blocks
 for delete to authenticated using (auth.uid() = blocker_id);

create or replace function public.is_mutual_match(a uuid,b uuid)
returns boolean language sql stable security definer set search_path = public
as $$
 select exists(select 1 from public.member_likes x
  join public.member_likes y on y.from_member=x.to_member and y.to_member=x.from_member
  where x.from_member=a and x.to_member=b)
 and not exists(select 1 from public.member_blocks z
  where (z.blocker_id=a and z.blocked_id=b) or (z.blocker_id=b and z.blocked_id=a));
$$;
revoke all on function public.is_mutual_match(uuid,uuid) from public;
grant execute on function public.is_mutual_match(uuid,uuid) to authenticated;

create table if not exists public.messages (
 id bigint generated always as identity primary key,
 sender_id uuid not null references auth.users(id) on delete cascade,
 recipient_id uuid not null references auth.users(id) on delete cascade,
 body varchar(105) not null check(char_length(body) between 1 and 105),
 created_at timestamptz not null default now(),
 check(sender_id <> recipient_id)
);
create index if not exists messages_pair_idx on public.messages(sender_id,recipient_id,created_at desc);
alter table public.messages enable row level security;
drop policy if exists "Matched members read their messages" on public.messages;
create policy "Matched members read their messages" on public.messages
 for select to authenticated using (
  (auth.uid()=sender_id or auth.uid()=recipient_id)
  and public.is_mutual_match(sender_id,recipient_id)
 );
drop policy if exists "Matched members send messages" on public.messages;
create policy "Matched members send messages" on public.messages
 for insert to authenticated with check (
  auth.uid()=sender_id and public.is_mutual_match(sender_id,recipient_id)
 );

create table if not exists public.member_reports (
 id bigint generated always as identity primary key,
 reporter_id uuid not null references auth.users(id) on delete cascade,
 reported_id uuid not null references auth.users(id) on delete cascade,
 reason varchar(40) not null check(reason in ('fake_profile','harassment','scam_or_money','underage_concern','inappropriate_content','other')),
 details varchar(500) not null default '',
 created_at timestamptz not null default now(),
 status varchar(16) not null default 'open' check(status in ('open','reviewing','resolved','dismissed')),
 check(reporter_id <> reported_id)
);
alter table public.member_reports enable row level security;
drop policy if exists "Members submit reports" on public.member_reports;
create policy "Members submit reports" on public.member_reports
 for insert to authenticated with check(auth.uid()=reporter_id);
-- Reports are intentionally not readable by ordinary members; expose them only through a secured admin workflow.


-- Member-visible security alerts for Supabase-authenticated accounts.
create table if not exists public.security_notifications (
 id bigint generated always as identity primary key,
 member_id uuid not null references auth.users(id) on delete cascade,
 event_type varchar(64) not null,
 details varchar(240) not null default '',
 created_at timestamptz not null default now(),
 read_at timestamptz
);
create index if not exists security_notifications_member_created_idx
 on public.security_notifications(member_id,created_at desc);
alter table public.security_notifications enable row level security;
drop policy if exists "Members read own security alerts" on public.security_notifications;
create policy "Members read own security alerts" on public.security_notifications
 for select to authenticated using (auth.uid()=member_id);
drop policy if exists "Members create own security alerts" on public.security_notifications;
create policy "Members create own security alerts" on public.security_notifications
 for insert to authenticated with check (auth.uid()=member_id);
drop policy if exists "Members mark own security alerts read" on public.security_notifications;
create policy "Members mark own security alerts read" on public.security_notifications
 for update to authenticated using (auth.uid()=member_id) with check (auth.uid()=member_id);
