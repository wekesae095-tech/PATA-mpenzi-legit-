-- Profile photo gallery: require at least 8 photos before a profile appears in Discovery.
create table if not exists public.member_photos (
 id uuid primary key default gen_random_uuid(),
 member_id uuid not null references auth.users(id) on delete cascade,
 photo_url text not null,
 storage_path text not null unique,
 sort_order smallint not null default 0,
 created_at timestamptz not null default now()
);
create index if not exists member_photos_member_order_idx on public.member_photos(member_id,sort_order);
alter table public.member_photos enable row level security;
drop policy if exists "Signed-in adults can view profile photos" on public.member_photos;
create policy "Signed-in adults can view profile photos" on public.member_photos
 for select to authenticated using (
  exists(select 1 from public.member_profiles viewer where viewer.member_id=auth.uid() and viewer.age>=18)
 );
drop policy if exists "Members add own profile photos" on public.member_photos;
create policy "Members add own profile photos" on public.member_photos
 for insert to authenticated with check (auth.uid()=member_id and storage_path like auth.uid()::text || '/%');
drop policy if exists "Members delete own profile photos" on public.member_photos;
create policy "Members delete own profile photos" on public.member_photos
 for delete to authenticated using (auth.uid()=member_id);

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('member-photos','member-photos',false,8388608,array['image/jpeg','image/png','image/webp'])
on conflict(id) do update set public=false,file_size_limit=8388608,allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists "Profile photos are publicly viewable" on storage.objects;
create policy "Verified adult members can view profile photos" on storage.objects
 for select to authenticated using (
  bucket_id='member-photos' and exists(
   select 1 from public.member_photos p
   join public.member_profiles viewer on viewer.member_id=auth.uid() and viewer.age>=18
   where p.storage_path=name
  )
 );
drop policy if exists "Members upload their own profile photos" on storage.objects;
create policy "Members upload their own profile photos" on storage.objects
 for insert to authenticated with check (bucket_id='member-photos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "Members delete their own profile photos" on storage.objects;
create policy "Members delete their own profile photos" on storage.objects
 for delete to authenticated using (bucket_id='member-photos' and (storage.foldername(name))[1]=auth.uid()::text);

-- Keep a hard cap of 12 images per member, while Discovery requires at least 8.
create or replace function public.enforce_member_photo_limit()
returns trigger language plpgsql set search_path=public as $$
begin
 perform pg_advisory_xact_lock(hashtextextended(new.member_id::text,0));
 if (select count(*) from public.member_photos where member_id=new.member_id)>=12 then
  raise exception 'A profile can contain at most 12 photos.';
 end if;
 return new;
end $$;
drop trigger if exists member_photos_limit on public.member_photos;
create trigger member_photos_limit before insert on public.member_photos
 for each row execute function public.enforce_member_photo_limit();
