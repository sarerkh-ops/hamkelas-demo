-- Hamkelas: class management and role-based access.
-- Apply this migration to a new Supabase project before deploying functions.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 60),
  role text not null default 'member' check (role in ('admin','member')),
  created_at timestamptz not null default now()
);

create table if not exists public.classes (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 80),
  description text not null default '' check (char_length(description) <= 240),
  created_by uuid not null references public.profiles(user_id),
  created_at timestamptz not null default now()
);

create table if not exists public.class_members (
  class_id uuid not null references public.classes(id) on delete cascade,
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (class_id,user_id)
);

-- Login codes are private admin data; never expose them through profiles.
create table if not exists public.member_access (
  user_id uuid primary key references public.profiles(user_id) on delete cascade,
  login_code text not null unique check (login_code ~ '^[A-Z0-9_-]{4,20}$'),
  created_at timestamptz not null default now()
);

create or replace function public.is_admin()
returns boolean language sql stable security definer
set search_path = public, auth
as $$
  select exists (select 1 from public.profiles where user_id = auth.uid() and role = 'admin');
$$;

create or replace function public.is_class_member(target_class uuid)
returns boolean language sql stable security definer
set search_path = public, auth
as $$
  select exists (select 1 from public.class_members where class_id = target_class and user_id = auth.uid());
$$;

create or replace function public.can_view_profile(target_user uuid)
returns boolean language sql stable security definer
set search_path = public, auth
as $$
  select auth.uid() = target_user
     or public.is_admin()
     or exists (
       select 1
       from public.class_members mine
       join public.class_members theirs on theirs.class_id = mine.class_id
       where mine.user_id = auth.uid() and theirs.user_id = target_user
     );
$$;

create or replace function public.handle_new_auth_user()
returns trigger language plpgsql security definer
set search_path = public, auth
as $$
begin
  insert into public.profiles(user_id, display_name, role)
  values (
    new.id,
    coalesce(nullif(new.raw_user_meta_data->>'display_name',''), 'عضو'),
    'member'
  ) on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_hamkelas on auth.users;
create trigger on_auth_user_created_hamkelas
after insert on auth.users
for each row execute procedure public.handle_new_auth_user();

alter table public.profiles enable row level security;
alter table public.classes enable row level security;
alter table public.class_members enable row level security;
alter table public.member_access enable row level security;

drop policy if exists "profiles visible to self classmates and admins" on public.profiles;
create policy "profiles visible to self classmates and admins"
on public.profiles for select to authenticated
using (public.can_view_profile(user_id));

drop policy if exists "admins manage classes" on public.classes;
create policy "admins read classes"
on public.classes for select to authenticated
using (public.is_admin() or public.is_class_member(id));
create policy "admins create classes"
on public.classes for insert to authenticated
with check (public.is_admin() and created_by = auth.uid());
create policy "admins update classes"
on public.classes for update to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admins delete classes"
on public.classes for delete to authenticated
using (public.is_admin());

drop policy if exists "class roster visible to participants" on public.class_members;
create policy "class roster visible to participants"
on public.class_members for select to authenticated
using (public.is_admin() or user_id = auth.uid() or public.is_class_member(class_id));
create policy "admins add class members"
on public.class_members for insert to authenticated
with check (public.is_admin());
create policy "admins remove class members"
on public.class_members for delete to authenticated
using (public.is_admin());

drop policy if exists "login codes admin only" on public.member_access;
create policy "login codes admin only"
on public.member_access for select to authenticated
using (public.is_admin());

grant usage on schema public to authenticated;
grant select on public.profiles, public.classes, public.class_members, public.member_access to authenticated;
grant insert, update, delete on public.classes to authenticated;
grant insert, delete on public.class_members to authenticated;
