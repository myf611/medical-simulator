-- Включает Row Level Security на всех таблицах симулятора.
-- Бэкенд работает с сервисным ключом Supabase, который обходит RLS, поэтому сайт продолжит работать.
-- Зато публичный (anon) ключ проекта, если он где-то окажется, больше не даст читать или менять эти таблицы.
-- Выполнить один раз в Supabase: SQL Editor → вставить → Run.
alter table if exists public.organizations          enable row level security;
alter table if exists public.students               enable row level security;
alter table if exists public.cases                  enable row level security;
alter table if exists public.attempts               enable row level security;
alter table if exists public.admins                 enable row level security;
alter table if exists public.feedback               enable row level security;
alter table if exists public.telegram_links         enable row level security;
alter table if exists public.telegram_verifications enable row level security;
alter table if exists public.lab_tests              enable row level security;
alter table if exists public.workplaces             enable row level security;
