-- =====================================================================
-- USC CES Portal : attendance update
-- Paste into Supabase > SQL Editor and click Run (safe to run more than once).
-- =====================================================================

-- 1) Attendance column (existing sign-ups start as "not yet marked present")
alter table public.signups add column if not exists attended boolean not null default false;

-- 2) Only teachers may change attendance, and only that one column
grant update (attended) on public.signups to authenticated;
drop policy if exists "signups mark attendance" on public.signups;
create policy "signups mark attendance" on public.signups
  for update to authenticated
  using (public.is_teacher()) with check (public.is_teacher());

-- 3) Joining is now blocked once an activity has ended (Philippine time)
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

  select * into a from activities where id = p_activity for update;
  if not found then raise exception 'Activity not found.'; end if;

  if (a.date + a.end_time) < (now() at time zone 'Asia/Manila') then
    raise exception 'This activity has already ended.';
  end if;

  if exists (select 1 from signups where activity_id = p_activity and student_id = auth.uid()) then
    raise exception 'You already joined this activity.';
  end if;

  select count(*) into taken from signups where activity_id = p_activity;
  if taken >= a.slots then raise exception 'This activity is already full.'; end if;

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
