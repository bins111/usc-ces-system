-- =====================================================================
-- USC CES Portal : database setup for Supabase
-- Paste this whole file into Supabase > SQL Editor, then click Run.
-- =====================================================================

-- ---------- TABLES ----------
create table if not exists public.profiles (
  id                uuid primary key references auth.users(id) on delete cascade,
  id_number         text not null unique check (id_number ~ '^[0-9]{8}$'),
  full_name         text not null,
  role              text not null default 'student' check (role in ('student','teacher')),
  requested_teacher boolean not null default false,
  created_at        timestamptz not null default now()
);

create table if not exists public.activities (
  id          uuid primary key default gen_random_uuid(),
  title       text not null,
  description text,
  date        date not null,
  venue       text not null,
  ces         integer not null check (ces >= 0),
  slots       integer not null check (slots >= 1),
  start_time  time not null,
  end_time    time not null,
  created_by  uuid references public.profiles(id) on delete set null,
  created_at  timestamptz not null default now(),
  check (end_time > start_time)
);

create table if not exists public.signups (
  activity_id uuid not null references public.activities(id) on delete cascade,
  student_id  uuid not null references public.profiles(id) on delete cascade,
  created_at  timestamptz not null default now(),
  primary key (activity_id, student_id)
);

-- ---------- NEW ACCOUNT -> PROFILE (enforces the 8-digit ID number) ----------
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
declare idn text := new.raw_user_meta_data->>'id_number';
begin
  if idn is null or idn !~ '^[0-9]{8}$' then
    raise exception 'Invalid ID number. It must be exactly 8 digits.';
  end if;
  insert into public.profiles (id, id_number, full_name, requested_teacher)
  values (new.id, idn,
          coalesce(nullif(trim(new.raw_user_meta_data->>'full_name'), ''), 'Unnamed'),
          coalesce((new.raw_user_meta_data->>'wants_teacher')::boolean, false));
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- HELPER: is the current user an approved teacher? ----------
create or replace function public.is_teacher()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'teacher');
$$;

-- ---------- ROW LEVEL SECURITY ----------
alter table public.profiles   enable row level security;
alter table public.activities enable row level security;
alter table public.signups    enable row level security;

-- profiles: see your own; teachers see all (to view student names). Nobody edits via the app.
drop policy if exists "profiles read" on public.profiles;
create policy "profiles read" on public.profiles
  for select to authenticated using (id = auth.uid() or public.is_teacher());

-- activities: everyone logged in can read; only teachers can add / edit / delete
drop policy if exists "activities read" on public.activities;
create policy "activities read" on public.activities
  for select to authenticated using (true);

drop policy if exists "activities insert" on public.activities;
create policy "activities insert" on public.activities
  for insert to authenticated with check (public.is_teacher());

drop policy if exists "activities update" on public.activities;
create policy "activities update" on public.activities
  for update to authenticated using (public.is_teacher()) with check (public.is_teacher());

drop policy if exists "activities delete" on public.activities;
create policy "activities delete" on public.activities
  for delete to authenticated using (public.is_teacher());

-- signups: students see their own, teachers see all.
-- Joining only happens through join_activity() below (no insert policy on purpose).
-- Students may leave their own; teachers may remove anyone.
drop policy if exists "signups read" on public.signups;
create policy "signups read" on public.signups
  for select to authenticated using (student_id = auth.uid() or public.is_teacher());

drop policy if exists "signups delete" on public.signups;
create policy "signups delete" on public.signups
  for delete to authenticated using (student_id = auth.uid() or public.is_teacher());

-- ---------- JOIN: checks role, slots and time conflicts on the server ----------
create or replace function public.join_activity(p_activity uuid)
returns void language plpgsql security definer set search_path = public as $$
declare
  a public.activities;
  taken integer;
  clash text;
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  if not exists (select 1 from profiles where id = auth.uid() and role = 'student') then
    raise exception 'Only students can join activities.';
  end if;

  select * into a from activities where id = p_activity for update;  -- lock row: prevents overbooking
  if not found then raise exception 'Activity not found.'; end if;

  if exists (select 1 from signups where activity_id = p_activity and student_id = auth.uid()) then
    raise exception 'You already joined this activity.';
  end if;

  select count(*) into taken from signups where activity_id = p_activity;
  if taken >= a.slots then raise exception 'This activity is already full.'; end if;

  -- overlapping time on the same date (back-to-back is allowed)
  select o.title into clash
  from signups s join activities o on o.id = s.activity_id
  where s.student_id = auth.uid() and o.date = a.date
    and a.start_time < o.end_time and o.start_time < a.end_time
  limit 1;
  if clash is not null then
    raise exception 'Time conflict with "%".', clash;
  end if;

  insert into signups (activity_id, student_id) values (p_activity, auth.uid());
end $$;

revoke execute on function public.join_activity(uuid) from public, anon;
grant  execute on function public.join_activity(uuid) to authenticated;

-- ---------- Teachers can't shrink slots below the number already joined ----------
create or replace function public.check_slots()
returns trigger language plpgsql as $$
begin
  if new.slots < (select count(*) from public.signups where activity_id = new.id) then
    raise exception 'Slots can''t be fewer than the students already joined.';
  end if;
  return new;
end $$;

drop trigger if exists activities_check_slots on public.activities;
create trigger activities_check_slots
  before update on public.activities
  for each row execute function public.check_slots();

-- ---------- Activity list with "how many joined" (students can't read others' signups) ----------
create or replace view public.activity_list as
  select a.*, (select count(*) from public.signups s where s.activity_id = a.id)::int as taken
  from public.activities a;

revoke all on public.activity_list from anon;
grant select on public.activity_list to authenticated;

-- =====================================================================
-- APPROVING A TEACHER (run this later, after the teacher has registered):
--   update public.profiles set role = 'teacher' where id_number = '12345678';
-- Or: Table Editor > profiles > change the "role" cell to teacher.
-- Teachers who ticked "I'm a teacher" show requested_teacher = true.
-- =====================================================================
