-- Captures changes that were applied directly to the live database on
-- 2026-12-25 and were never written to a migration file. Without this file an
-- environment built only from supabase/migrations is missing objects the
-- current code depends on:
--   * components/NotesTab.tsx writes targets.notes
--   * the worker upserts hosts with on_conflict=target_id,ip and subdomains
--     with on_conflict=target_id,name, which need matching unique indexes
--   * the "Re-scan" button calls retry_scan() on a finished scan
-- Every statement is idempotent, so applying it to the live database is a no-op.

-- 1. Free-text notes on a target (NotesTab).
alter table public.targets add column if not exists notes text;

-- 2. Keyset-pagination indexes used by the paged list queries.
create index if not exists subdomains_target_id_id_idx on public.subdomains (target_id, id);
create index if not exists findings_target_id_id_idx   on public.findings   (target_id, id);
create index if not exists hosts_target_id_id_idx      on public.hosts      (target_id, id);

-- 3. Natural keys for the worker's upserts. Refuse to continue, with a clear
--    message, if an older database still holds duplicates: they must be merged
--    first (re-point findings, host_history, activities and web_screenshots to
--    the surviving row) because a unique index cannot be built over them.
do $$
begin
  if exists (select 1 from public.hosts group by target_id, ip having count(*) > 1) then
    raise exception 'public.hosts has duplicate (target_id, ip) rows: merge them before applying this migration';
  end if;
  if exists (select 1 from public.subdomains group by target_id, name having count(*) > 1) then
    raise exception 'public.subdomains has duplicate (target_id, name) rows: merge them before applying this migration';
  end if;
end
$$;

create unique index if not exists hosts_target_ip_uidx        on public.hosts      (target_id, ip);
create unique index if not exists subdomains_target_name_uidx on public.subdomains (target_id, name);

-- 4. Keep planner statistics fresh on the tables that churn during scans.
alter table public.findings      set (autovacuum_analyze_scale_factor = 0.02, autovacuum_vacuum_scale_factor = 0.05);
alter table public.subdomains    set (autovacuum_analyze_scale_factor = 0.02, autovacuum_vacuum_scale_factor = 0.05);
alter table public.scans         set (autovacuum_analyze_scale_factor = 0.02, autovacuum_vacuum_scale_factor = 0.05);
alter table public.hosts         set (autovacuum_analyze_scale_factor = 0.02, autovacuum_vacuum_scale_factor = 0.05);
alter table public.notifications set (autovacuum_analyze_scale_factor = 0.05);
alter table public.host_history  set (autovacuum_analyze_scale_factor = 0.05);
alter table public.activities    set (autovacuum_analyze_scale_factor = 0.05);
alter table public.scan_logs     set (autovacuum_analyze_scale_factor = 0.05);

-- 5. retry_scan: also allow re-running a finished scan on demand.
create or replace function public.retry_scan(p_scan_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.scans
  set status = 'queued', error = null, started_at = null, finished_at = null,
      stage = null, stages = '{}'::jsonb, retry_count = retry_count + 1
  where id = p_scan_id and (public.recon_is_admin() or requested_by = auth.uid())
    and (
      -- resume a genuinely failed scan, within its retry budget
      (status = 'failed' and retry_count < max_retries)
      -- or re-run a completed scan on demand (the "Re-scan" button)
      or status = 'done'
    );
  return found;
end;
$$;

revoke all on function public.retry_scan(uuid) from public;
revoke all on function public.retry_scan(uuid) from anon;
grant execute on function public.retry_scan(uuid) to authenticated;

notify pgrst, 'reload schema';
