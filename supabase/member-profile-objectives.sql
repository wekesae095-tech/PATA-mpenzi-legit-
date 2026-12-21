-- Pata Mpenzi Legit: schema extension for the 10 registration/profile objectives.
-- Run this in the connected Supabase project's SQL editor before enabling Supabase profile saves.
alter table public.member_profiles
 add column if not exists gender varchar(40) not null default '',
 add column if not exists country varchar(60) not null default '',
 add column if not exists region varchar(60) not null default '',
 add column if not exists relationship_intent varchar(60) not null default '',
 add column if not exists education varchar(60) not null default '',
 add column if not exists occupation varchar(80) not null default '',
 add column if not exists smoking varchar(30) not null default '',
 add column if not exists drinking varchar(30) not null default '',
 add column if not exists children varchar(40) not null default '',
 add column if not exists partner_age_min smallint,
 add column if not exists partner_age_max smallint,
 add column if not exists partner_location varchar(100) not null default '',
 add column if not exists partner_intent varchar(60) not null default '',
 add column if not exists public_consent boolean not null default false,
 add column if not exists rules_consent boolean not null default false;
