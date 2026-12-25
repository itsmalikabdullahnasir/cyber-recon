-- What the worker and the queue buttons do with a scan once it is queued.
-- The first four are for the worker only (service role).
set local lock_timeout = '4s';

-- Take the next scan: highest priority, then the person with the fewest
-- running scans, then the oldest.
create or replace function public.claim_scan(p_worker text, p_modes text[] default null,
  p_busy_inputs text[] default null, p_lease_seconds integer default 90)
returns setof public.scans
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  if nullif(btrim(p_worker), '') is null then raise exception 'claim_scan needs a worker name'; end if;
  -- Short and serial: otherwise two workers could each start a scan of the same input.
  perform pg_advisory_xact_lock(hashtext('recon.claim'));
  return query
    update public.scans s
    set status = 'running', claimed_by = p_worker, started_at = now(), finished_at = null, error = null, run_after = null,
        worker_heartbeat_at = now(), lease_expires_at = now() + make_interval(secs => greatest(15, least(coalesce(p_lease_seconds, 90), 3600)))
    where s.status = 'queued' and s.id = (
      select q.id from public.scans q
      left join (select r.requested_by, count(*) n from public.scans r where r.status = 'running' group by r.requested_by) busy
        on busy.requested_by = q.requested_by
      where q.status = 'queued' and (q.run_after is null or q.run_after <= now())
        and (coalesce(cardinality(p_modes), 0) = 0 or q.mode = any (p_modes))
        and lower(btrim(q.input)) <> all (coalesce(p_busy_inputs, '{}'))
        and not exists (select 1 from public.scans r where r.status = 'running' and lower(btrim(r.input)) = lower(btrim(q.input)))
      order by q.priority desc, coalesce(busy.n, 0), q.created_at, q.id
      limit 1
      for update of q skip locked)
    returning s.*;
end;
$$;

-- Returns the scan's status. Null means stop: the row is gone, or another worker has it.
create or replace function public.heartbeat_scan(p_scan uuid, p_worker text, p_lease_seconds integer default 90)
returns text
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare v_status text;
begin
  update public.scans
  set worker_heartbeat_at = now(), claimed_by = p_worker,
      lease_expires_at = now() + make_interval(secs => greatest(15, least(coalesce(p_lease_seconds, 90), 3600)))
  where id = p_scan and status = 'running' and (claimed_by = p_worker or claimed_by is null);
  if found then return 'running'; end if;
  select status into v_status from public.scans where id = p_scan;
  return nullif(v_status, 'running');
end;
$$;

-- Scans whose worker died. They go back in the queue after 2, 4 and 8 minutes;
-- a fourth crash fails them. This never touches the person's retry budget.
create or replace function public.reap_expired_scans()
returns integer
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare v_count integer;
begin
  with dead as (
    select id, crash_count from public.scans
    where status = 'running'
      -- Scans claimed before leases existed count from their last sign of life.
      and coalesce(lease_expires_at, coalesce(worker_heartbeat_at, started_at, created_at) + interval '10 minutes') < now()
    for update skip locked
  )
  update public.scans s
  set status = case when d.crash_count < 3 then 'queued' else 'failed' end,
      error = case when d.crash_count < 3 then 'The worker stopped during this scan. It will start again by itself.'
                   else 'The worker stopped 4 times during this scan, so it was given up. Start a new scan, or run it with fewer modules.' end,
      run_after = case when d.crash_count < 3 then now() + interval '1 minute' * power(2, d.crash_count + 1) end,
      finished_at = case when d.crash_count < 3 then null else now() end,
      started_at = case when d.crash_count < 3 then null else s.started_at end,
      stage = case when d.crash_count < 3 then null else s.stage end,
      stages = case when d.crash_count < 3 then '{}'::jsonb else s.stages end,
      completed_stages = case when d.crash_count < 3 then 0 else s.completed_stages end,
      failed_stages = case when d.crash_count < 3 then 0 else s.failed_stages end,
      crash_count = d.crash_count + 1, claimed_by = null, lease_expires_at = null
  from dead d where s.id = d.id;
  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

-- The one way a finished scan gets back in the queue. 'retry' repeats a failed
-- scan and uses one of its retries; 'rescan' repeats a finished one and starts
-- the count again.
create or replace function public.requeue_scan(p_scan_id uuid, p_reason text default 'retry')
returns boolean
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  perform public._require_writer();
  if p_reason is null or p_reason not in ('retry', 'rescan') then raise exception 'The reason must be retry or rescan.'; end if;
  update public.scans
  set status = 'queued', error = null, stage = null, stages = '{}'::jsonb, diff = null,
      started_at = null, finished_at = null, last_stage_at = null, worker_heartbeat_at = null, duration_seconds = null,
      total_stages = 0, completed_stages = 0, failed_stages = 0,
      hosts_discovered = 0, findings_created = 0, findings_updated = 0, findings_resolved = 0,
      claimed_by = null, lease_expires_at = null, run_after = null, crash_count = 0,
      retry_count = case when p_reason = 'retry' then retry_count + 1 else 0 end
  where id = p_scan_id and (public.recon_is_admin() or requested_by = auth.uid())
    and case when p_reason = 'retry' then status = 'failed' and retry_count < max_retries else status = 'done' end;
  return found;
end;
$$;

create or replace function public.retry_scan(p_scan_id uuid)
returns boolean
language sql security definer
set search_path = public, pg_temp
as $$
  select public.requeue_scan(p_scan_id,
    case when (select status from public.scans where id = p_scan_id) = 'done' then 'rescan' else 'retry' end);
$$;

create or replace function public.retry_failed_scans(p_preview boolean default false)
returns integer
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare ids uuid[];
begin
  select coalesce(array_agg(id), '{}') into ids from public.scans
  where requested_by = auth.uid() and status = 'failed'
    and coalesce(finished_at, created_at) > now() - interval '7 days'
    and coalesce(error, '') !~* 'cancel|stopped by|deleted'
    and retry_count < max_retries;
  if p_preview then return cardinality(ids); end if;
  return (select count(*) filter (where public.requeue_scan(x, 'retry')) from unnest(ids) x);
end;
$$;

create or replace function public.cancel_scan(p_scan_id uuid)
returns boolean
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  update public.scans
  set status = 'failed', error = 'cancelled by user', finished_at = now(), lease_expires_at = null, run_after = null
  where id = p_scan_id and public.recon_is_member() and (public.recon_is_admin() or requested_by = auth.uid())
    and status in ('queued', 'running');
  return found;
end;
$$;

create or replace function public.cancel_queued_scans(p_preview boolean default false)
returns integer
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare changed integer;
begin
  if p_preview then
    return (select count(*) from public.scans where requested_by = auth.uid() and status = 'queued');
  end if;
  update public.scans set status = 'failed', error = 'cancelled by user', finished_at = now(), run_after = null
  where requested_by = auth.uid() and status = 'queued';
  get diagnostics changed = row_count;
  return changed;
end;
$$;

-- Deletes at most 300 scans per call, oldest first, because every one also
-- clears the scan id on its hosts, subdomains and findings. The preview counts
-- all of them: call again until it returns 0.
create or replace function public.clear_old_scans(p_days integer default 7, p_preview boolean default false)
returns integer
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '30s'
as $$
declare
  changed integer;
  -- A scan that was run again counts from its last run.
  cutoff timestamptz := now() - make_interval(days => greatest(1, least(coalesce(p_days, 7), 3650)));
begin
  perform public._require_writer();
  if p_preview then
    return (select count(*) from public.scans where requested_by = auth.uid() and status in ('done', 'failed')
              and coalesce(finished_at, created_at) < cutoff);
  end if;
  delete from public.scans where id in (
    select id from public.scans where requested_by = auth.uid() and status in ('done', 'failed')
      and coalesce(finished_at, created_at) < cutoff
    order by created_at limit 300);
  get diagnostics changed = row_count;
  return changed;
end;
$$;

revoke all on function public.claim_scan(text, text[], text[], integer), public.heartbeat_scan(uuid, text, integer),
  public.reap_expired_scans() from public, anon, authenticated;
grant execute on function public.claim_scan(text, text[], text[], integer), public.heartbeat_scan(uuid, text, integer),
  public.reap_expired_scans() to service_role;
revoke all on function public.requeue_scan(uuid, text), public.retry_scan(uuid), public.retry_failed_scans(boolean),
  public.cancel_scan(uuid), public.cancel_queued_scans(boolean), public.clear_old_scans(integer, boolean) from public, anon;
grant execute on function public.requeue_scan(uuid, text), public.retry_scan(uuid), public.retry_failed_scans(boolean),
  public.cancel_scan(uuid), public.cancel_queued_scans(boolean), public.clear_old_scans(integer, boolean) to authenticated, service_role;

notify pgrst, 'reload schema';
