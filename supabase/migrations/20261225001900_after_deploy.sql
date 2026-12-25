-- APPLY ONLY AFTER the new website and the new worker are live. The versions
-- before them still insert scans from the browser and delete hosts directly.
set local lock_timeout = '4s';

-- 1. Every scan goes through enqueue_scans(), which holds the limits and the scope check.
drop policy if exists "own scans insert" on public.scans;
-- From the browser a scan can only be stopped. Running it again goes through
-- retry_scan(), which counts the tries.
drop policy if exists "owner or admin update" on public.scans;
create policy "owner or admin update" on public.scans for update to authenticated
  using ((select public.recon_is_admin()) or (requested_by = (select auth.uid()) and (select public.recon_can_write())))
  with check ((select public.recon_is_admin())
    or (requested_by = (select auth.uid()) and (select public.recon_can_write()) and status = 'failed'));

-- 2. A host with findings can only be deleted by delete_host() or delete_assets(),
--    which take the findings along instead of leaving them without a host.
--    Checked at the end of the statement, so deleting a whole group still works.
do $$
begin
  if exists (select 1 from pg_constraint where conname = 'findings_host_id_fkey' and confdeltype <> 'a') then
    alter table public.findings drop constraint findings_host_id_fkey;
    alter table public.findings add constraint findings_host_id_fkey foreign key (host_id) references public.hosts(id) on delete no action not valid;
  end if;
end
$$;

-- 3. The old dashboard totals. Nothing reads them since 20261225001600.
drop function if exists public.refresh_dashboard_totals();
drop table if exists public.dashboard_totals_cache;

notify pgrst, 'reload schema';
