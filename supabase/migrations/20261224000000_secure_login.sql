-- Secure login: Supabase Auth accounts + role-based row level security.
-- No existing rows are changed or deleted. The old public.users table is
-- locked (not dropped) so nothing in it can be read or edited through the API.
begin;

create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  username   text not null unique check (username ~ '^[a-z0-9]+([._-][a-z0-9]+)*$'),
  name       text not null check (length(trim(name)) > 0),
  role       text not null check (role in ('admin','accountant','viewer')),
  created_at timestamptz not null default now()
);

-- Role lookup lives in a schema the API does not expose.
create schema if not exists private;
create or replace function private.app_role() returns text
language sql stable security definer set search_path = ''
as $$ select role from public.profiles where id = (select auth.uid()) $$;
revoke all on function private.app_role() from public;
grant usage on schema private to authenticated;
grant execute on function private.app_role() to authenticated;

-- There must always be at least one administrator.
create or replace function private.keep_one_admin() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if old.role = 'admin' and (tg_op = 'DELETE' or new.role <> 'admin') then
    perform pg_advisory_xact_lock(275275);
    if not exists (select 1 from public.profiles where role = 'admin' and id <> old.id) then
      raise exception 'Cannot remove the last administrator';
    end if;
  end if;
  if tg_op = 'DELETE' then return old; end if;
  return new;
end $$;
revoke all on function private.keep_one_admin() from public;
drop trigger if exists keep_one_admin on public.profiles;
create trigger keep_one_admin before update or delete on public.profiles
  for each row execute function private.keep_one_admin();

-- Remove every existing policy (any permissive one would defeat the new rules),
-- then switch RLS on and take all access away from signed-out visitors.
do $$
declare t text; p record;
begin
  foreach t in array array['profiles','users','settings','accounts','transactions','members','member_payments'] loop
    for p in select policyname from pg_policies where schemaname = 'public' and tablename = t loop
      execute format('drop policy %I on public.%I', p.policyname, t);
    end loop;
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from public, anon, authenticated', t);
  end loop;
end $$;

-- Profiles: read your own; admins read all. Changes only via the manage-users function.
grant select on public.profiles to authenticated;
grant select, insert, update, delete on public.profiles to service_role;
create policy profiles_read on public.profiles for select to authenticated
  using (id = (select auth.uid()) or (select private.app_role()) = 'admin');

-- Business data: every role reads; admin and accountant write.
do $$
declare t text;
begin
  foreach t in array array['settings','accounts','transactions','members','member_payments'] loop
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format($p$create policy app_read on public.%I for select to authenticated
      using ((select private.app_role()) is not null)$p$, t);
    execute format($p$create policy app_insert on public.%I for insert to authenticated
      with check ((select private.app_role()) in ('admin','accountant'))$p$, t);
    execute format($p$create policy app_update on public.%I for update to authenticated
      using ((select private.app_role()) in ('admin','accountant'))
      with check ((select private.app_role()) in ('admin','accountant'))$p$, t);
    execute format($p$create policy app_delete on public.%I for delete to authenticated
      using ((select private.app_role()) in ('admin','accountant'))$p$, t);
  end loop;
end $$;

-- Member photos: drop old policies naming this bucket; only writers may upload.
do $$
declare p record;
begin
  for p in select policyname from pg_policies
    where schemaname = 'storage' and tablename = 'objects'
      and coalesce(qual,'') || coalesce(with_check,'') like '%member-photos%' loop
    execute format('drop policy %I on storage.objects', p.policyname);
  end loop;
end $$;
create policy member_photos_read on storage.objects for select to authenticated
  using (bucket_id = 'member-photos' and (select private.app_role()) is not null);
create policy member_photos_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'member-photos' and (select private.app_role()) in ('admin','accountant'));
create policy member_photos_update on storage.objects for update to authenticated
  using (bucket_id = 'member-photos' and (select private.app_role()) in ('admin','accountant'))
  with check (bucket_id = 'member-photos' and (select private.app_role()) in ('admin','accountant'));

commit;
