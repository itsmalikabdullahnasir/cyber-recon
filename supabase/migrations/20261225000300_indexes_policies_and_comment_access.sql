-- Supabase advisor clean-up. No rows are changed and nobody gains access.

-- 1. Foreign keys without an index make deletes and joins scan whole tables.
create index if not exists activities_host_id_idx on public.activities (host_id);
create index if not exists findings_subdomain_id_idx on public.findings (subdomain_id);
create index if not exists host_history_target_id_idx on public.host_history (target_id);
create index if not exists notifications_target_id_idx on public.notifications (target_id);
create index if not exists scans_profile_id_idx on public.scans (profile_id);
create index if not exists subdomains_scan_id_idx on public.subdomains (scan_id);
create index if not exists web_screenshots_scan_id_idx on public.web_screenshots (scan_id);
create index if not exists web_screenshots_subdomain_id_idx on public.web_screenshots (subdomain_id);

-- 2. Exact copies of indexes that stay in place.
drop index if exists public.findings_host_idx;
drop index if exists public.findings_target_idx;
drop index if exists public.host_history_host_idx;

-- 3. "Write" policies were FOR ALL, so every read checked two policies.
--    Same rule, split into insert / update / delete.
do $$
declare
  p record;
begin
  for p in
    select tablename, policyname, qual, with_check, array_to_string(roles, ', ') as role_list
    from pg_policies w
    where schemaname = 'public' and cmd = 'ALL' and permissive = 'PERMISSIVE'
      and with_check is not null
      and exists (select 1 from pg_policies r
                  where r.schemaname = 'public' and r.tablename = w.tablename
                    and r.cmd = 'SELECT' and r.permissive = 'PERMISSIVE'
                    and r.qual = w.qual and r.roles = w.roles)
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
    execute format('drop policy if exists %I on public.%I', p.policyname || ' (insert)', p.tablename);
    execute format('drop policy if exists %I on public.%I', p.policyname || ' (update)', p.tablename);
    execute format('drop policy if exists %I on public.%I', p.policyname || ' (delete)', p.tablename);
    execute format('create policy %I on public.%I for insert to %s with check (%s)',
                   p.policyname || ' (insert)', p.tablename, p.role_list, p.with_check);
    execute format('create policy %I on public.%I for update to %s using (%s) with check (%s)',
                   p.policyname || ' (update)', p.tablename, p.role_list, p.qual, p.with_check);
    execute format('create policy %I on public.%I for delete to %s using (%s)',
                   p.policyname || ' (delete)', p.tablename, p.role_list, p.qual);
  end loop;
end;
$$;

-- 4. Pin the search path; keep the event-trigger helper off the public API.
alter function public.recon_is_admin() set search_path = public;
do $$
begin
  -- Only the hosted project has this helper.
  if to_regprocedure('public.rls_auto_enable()') is not null then
    revoke execute on function public.rls_auto_enable() from public, anon, authenticated;
  end if;
end;
$$;

-- 5. Comments were readable by any signed-in user who knew a group id.
create or replace function public.get_finding_comments(p_group_id text default null)
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(jsonb_agg(to_jsonb(c) order by c.created_at desc), '[]'::jsonb)
  from public.finding_comments c
  join public.findings f on f.id = c.finding_id
  where p_group_id is not null
    and (public.recon_is_admin() or f.owner_id = auth.uid())
    and md5(jsonb_build_array(coalesce(nullif(f.cve_id, ''), f.title),
        f.host_id::text, coalesce(f.affected_url, ''))::text) = p_group_id;
$$;

revoke execute on function public.get_finding_comments(text) from public, anon;
grant execute on function public.get_finding_comments(text) to authenticated;

notify pgrst, 'reload schema';
