-- Who may read and change what.
--   Findings, comments, scans, logs and host history are shared by the team.
--   owner_id on a finding means "first reported by". Everyone except a viewer
--   may triage; deleting a finding or a scan needs its owner or an admin.
set local lock_timeout = '4s';

-- Start clean on every table this file covers.
do $$
declare p record;
begin
  for p in
    select tablename, policyname from pg_policies
    where schemaname = 'public' and tablename in ('activities', 'audit_logs', 'dashboard_totals_cache',
      'engagement_group_members', 'finding_comments', 'findings', 'host_history', 'hosts', 'notifications',
      'pipeline_profiles', 'scan_logs', 'scans', 'scope_entries', 'subdomains', 'targets', 'web_screenshots')
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end
$$;

-- 1. The whole team reads all of these.
do $$
declare t text;
begin
  foreach t in array array['activities', 'audit_logs', 'engagement_group_members', 'finding_comments',
    'findings', 'host_history', 'hosts', 'pipeline_profiles', 'scan_logs', 'scans', 'scope_entries', 'subdomains',
    'targets', 'web_screenshots'] loop
    execute format('create policy "team read" on public.%I for select to authenticated using ((select public.recon_is_member()))', t);
  end loop;
  -- 2. Shared working data: anyone but a viewer adds and changes it.
  foreach t in array array['activities', 'engagement_group_members', 'hosts', 'pipeline_profiles',
    'scope_entries', 'subdomains', 'targets'] loop
    execute format('create policy "team insert" on public.%I for insert to authenticated with check ((select public.recon_can_write()))', t);
    execute format('create policy "team update" on public.%I for update to authenticated using ((select public.recon_can_write())) with check ((select public.recon_can_write()))', t);
    execute format('create policy "team delete" on public.%I for delete to authenticated using ((select public.recon_can_write()))', t);
  end loop;
end
$$;
do $$
begin
  if to_regclass('public.dashboard_totals_cache') is not null then
    create policy "team read" on public.dashboard_totals_cache for select to authenticated using ((select public.recon_is_member()));
  end if;
end
$$;

-- 3. Findings.
create policy "team report" on public.findings for insert to authenticated
  with check ((select public.recon_can_write()) and (owner_id = (select auth.uid()) or (select public.recon_is_admin())));
create policy "team triage" on public.findings for update to authenticated
  using ((select public.recon_can_write())) with check ((select public.recon_can_write()));
create policy "owner or admin delete" on public.findings for delete to authenticated
  using ((select public.recon_is_admin()) or owner_id = (select auth.uid()));
create policy "team comment" on public.finding_comments for insert to authenticated
  with check (author_id = (select auth.uid()) and (select public.recon_can_write()));

-- 4. Scans. The insert policy keeps the queue rules for requests that skip
--    enqueue_scans(); 20261225001900 removes it once the website uses that.
create policy "own scans insert" on public.scans for insert to authenticated
  with check (requested_by = (select auth.uid()) and (select public.recon_can_write())
    and status = 'queued' and priority between 0 and 100 and retry_count = 0 and max_retries <= 3
    and (requested_by_email is null or lower(requested_by_email) = lower((select auth.jwt()) ->> 'email')));
-- 20261225001900 takes "queued" away, once the website uses retry_scan() for that.
create policy "owner or admin update" on public.scans for update to authenticated
  using ((select public.recon_is_admin()) or (requested_by = (select auth.uid()) and (select public.recon_can_write())))
  with check ((select public.recon_is_admin())
    or (requested_by = (select auth.uid()) and (select public.recon_can_write()) and status in ('queued', 'failed')));
create policy "owner or admin delete" on public.scans for delete to authenticated
  using ((select public.recon_is_admin()) or requested_by = (select auth.uid()));

-- 5. Notifications belong to the person they are addressed to; only the
--    worker writes them.
create policy "own notifications read" on public.notifications for select to authenticated
  using ((select public.recon_is_member()) and lower(user_email) = lower((select auth.jwt()) ->> 'email'));
create policy "own notifications update" on public.notifications for update to authenticated
  using ((select public.recon_is_member()) and lower(user_email) = lower((select auth.jwt()) ->> 'email'))
  with check (lower(user_email) = lower((select auth.jwt()) ->> 'email'));
create policy "own notifications delete" on public.notifications for delete to authenticated
  using ((select public.recon_is_member()) and lower(user_email) = lower((select auth.jwt()) ->> 'email'));

create policy "own audit insert" on public.audit_logs for insert to authenticated
  with check ((select public.recon_is_member()) and actor_id = (select auth.uid()));

-- 6. The app never reads these tables before sign-in.
do $$
declare t text;
begin
  for t in select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
           where n.nspname = 'public' and c.relkind in ('r', 'v', 'p') loop
    execute format('revoke all on public.%I from anon', t);
  end loop;
end
$$;

-- Live updates for the bell and the scan log. Realtime applies the policies
-- above, so nobody receives another person's notifications.
do $$
declare t text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach t in array array['notifications', 'scan_logs'] loop
      if not exists (select 1 from pg_publication_tables
                     where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
        execute format('alter publication supabase_realtime add table public.%I', t);
      end if;
    end loop;
  end if;
end
$$;

notify pgrst, 'reload schema';
