-- Dashboard numbers. Everything on the page now comes from the same rows, so
-- the tiles, the queue and the lists agree. Findings that are Fixed, False
-- Positive or Accepted Risk no longer count, and add no risk.
set local lock_timeout = '4s';

-- The old totals were recounted for every scan that finished, once per row, so
-- cancelling a long queue ran into the time limit and cancelled nothing.
-- 20261225001900 removes the table behind them.
drop trigger if exists scans_refresh_totals on public.scans;
drop function if exists public._refresh_totals_on_scan_finish();

-- What one open finding adds to a 0-100 risk score. Same rules as lib/risk.ts:
-- a CVE matched only by version counts as Low unless it is known to be exploited.
create or replace function public.finding_risk_weight(p_severity public.severity_t, p_status text, p_source text, p_verification text, p_tags text[])
returns integer
language sql immutable parallel safe
as $$
  select case when p_status in ('Fixed', 'False Positive', 'Accepted Risk') then 0
    when p_source = 'cve-local' and p_verification <> 'confirmed' and p_status <> 'Confirmed' and not coalesce(p_tags @> '{kev}', false)
      then case when p_severity = 'Info' then 0 else 2 end
    else case p_severity when 'Critical' then 40 when 'High' then 20 when 'Medium' then 8 when 'Low' then 2 else 0 end end;
$$;

-- Queued scans in the order the worker takes them, over everybody's scans.
create or replace function public._queue_order()
returns table (id uuid, pos bigint)
language sql stable
as $$
  select q.id, row_number() over (order by coalesce(q.run_after > now(), false), q.priority desc, coalesce(b.n, 0), q.created_at, q.id)
  from public.scans q
  left join (select requested_by, count(*) n from public.scans where status = 'running' group by requested_by) b on b.requested_by = q.requested_by
  where q.status = 'queued';
$$;

create or replace function public.get_dashboard_data()
returns jsonb
language sql stable
set search_path = public, pg_temp
as $$
  with s as materialized (
    select count(*) total, count(*) filter (where status = 'queued') queued, count(*) filter (where status = 'running') running,
           count(*) filter (where status = 'done') done, count(*) filter (where status = 'failed') failed
    from public.scans
  ), f as materialized (
    select count(*) total, count(*) filter (where severity = 'Critical') c, count(*) filter (where severity = 'High') h,
           count(*) filter (where severity = 'Medium') m, count(*) filter (where severity = 'Low') l, count(*) filter (where severity = 'Info') i
    from public.findings where status not in ('Fixed', 'False Positive', 'Accepted Risk')
  ), picked as materialized (
    -- All running, the next 20 in line, then the newest finished: about 60.
    select id, 1 part, row_number() over (order by started_at desc nulls last, id) n from public.scans where status = 'running'
    union all
    select id, 2, pos from public._queue_order() where pos <= 20
    union all
    (select id, 3, row_number() over (order by finished_at desc, id) from public.scans
     where finished_at is not null and status in ('done', 'failed') order by finished_at desc, id limit 60)
  ), shown as (
    select id, row_number() over (order by part, n) n from picked
  ), days as (
    select date_trunc('hour', created_at) h, count(*) cnt, count(*) filter (where status = 'queued') queued,
           count(*) filter (where status = 'running') running, count(*) filter (where status = 'done') done,
           count(*) filter (where status = 'failed') failed
    from public.scans where created_at >= date_trunc('day', now()) - interval '29 days' group by 1
  )
  select jsonb_build_object(
    'targets', coalesce((
      select jsonb_agg(to_jsonb(t) order by t.created_at desc)
      from (select id, name, category, domain, ip_range, scope, status, created_at, is_console
            from public.targets order by created_at desc limit 1000) t), '[]'::jsonb),
    'hosts', coalesce((
      select jsonb_agg(to_jsonb(h))
      from (select id, target_id, ip, status, exploitability, hostname, scan_id from public.hosts limit 200) h), '[]'::jsonb),
    'findings', coalesce((
      select jsonb_agg(to_jsonb(x) order by x.created_at desc)
      from (select id, target_id, title, severity, status, created_at, scan_id, cve_id
            from public.findings order by created_at desc limit 200) x), '[]'::jsonb),
    'activities', coalesce((
      select jsonb_agg(to_jsonb(a) order by a.created_at desc)
      from (select id, target_id, host_id, user_name, action, detail, created_at
            from public.activities order by created_at desc limit 20) a), '[]'::jsonb),
    'scans', coalesce((
      select jsonb_agg(to_jsonb(x) - 'n' order by x.n)
      from (select p.n, c.id, c.target_id, c.input, c.mode, c.status, c.stage, c.stages, c.error, c.requested_by_email,
                   c.created_at, c.started_at, c.finished_at, c.profile_id, c.pipeline, c.priority, c.retry_count, c.max_retries,
                   c.worker_heartbeat_at, c.duration_seconds, c.hosts_discovered, c.findings_created, c.findings_updated,
                   c.failed_stages, c.diff, c.schedule_id
            from shown p join public.scans c on c.id = p.id
            where p.n <= greatest(60, (select running + 20 from s))) x), '[]'::jsonb),
    'running_scan', (
      select to_jsonb(x)
      from (select id, target_id, input, mode, status, stage, stages, error, requested_by_email,
                   created_at, started_at, finished_at, profile_id, pipeline, worker_heartbeat_at
            from public.scans where status = 'running' order by started_at desc limit 1) x),
    'queue', (select jsonb_build_object('queued', queued, 'running', running, 'done', done, 'failed', failed) from s),
    'scan_series', (
      select jsonb_agg(coalesce(d.cnt, 0) order by g.h)
      from generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') g(h)
      left join days d on d.h = g.h),
    'scan_activity', (
      select jsonb_agg(jsonb_build_object('date', x.d::date, 'queued', x.queued, 'running', x.running, 'done', x.done, 'failed', x.failed) order by x.d)
      from (select g.d, coalesce(sum(d.queued), 0) queued, coalesce(sum(d.running), 0) running, coalesce(sum(d.done), 0) done, coalesce(sum(d.failed), 0) failed
            from generate_series(date_trunc('day', now()) - interval '29 days', date_trunc('day', now()), interval '1 day') g(d)
            left join days d on date_trunc('day', d.h) = g.d group by g.d) x),
    'scan_activity_24h', (
      select jsonb_agg(jsonb_build_object('date', g.h, 'queued', coalesce(d.queued, 0), 'running', coalesce(d.running, 0),
                                          'done', coalesce(d.done, 0), 'failed', coalesce(d.failed, 0)) order by g.h)
      from generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') g(h)
      left join days d on d.h = g.h),
    'totals', jsonb_build_object(
      'targets', (select count(*) from public.targets where not is_console),
      'hosts', (select count(*) from public.hosts),
      'live_hosts', (select count(*) from public.hosts where status = 'Live'),
      'findings', (select total from f), 'critical_findings', (select c + h from f),
      'scans', (select total from s), 'active_scans', (select queued + running from s),
      'severity', (select jsonb_build_object('Critical', c, 'High', h, 'Medium', m, 'Low', l, 'Info', i) from f)));
$$;

-- The place in line counts everybody's scans, because one worker serves them all.
create or replace function public.get_scan_lifecycle()
returns table (scan_id uuid, lifecycle_status text, last_stage_at timestamptz, total_stages integer, completed_stages integer, queue_position bigint)
language sql stable
set search_path = public, pg_temp
as $$
  with q as materialized (select id, pos from public._queue_order()),
  picked as (
    select id from public.scans where status = 'running'
    union (select id from q where pos <= 200)
    union (select id from public.scans where finished_at is not null order by finished_at desc limit 200)
    union (select id from public.scans where requested_by = (select auth.uid()) order by created_at desc limit 200)
  )
  select s.id,
    case when s.status = 'running' and coalesce(s.lease_expires_at, coalesce(s.last_stage_at, s.started_at, s.created_at) + interval '30 minutes') < now() then 'stalled'
         when s.status = 'failed' and s.error ilike '%cancel%' then 'cancelled'
         when s.status = 'done' then 'completed'
         else s.status end,
    s.last_stage_at, s.total_stages, s.completed_stages, q.pos
  from picked p join public.scans s on s.id = p.id left join q on q.id = s.id
  order by s.created_at desc;
$$;

create or replace function public.get_scan_summaries()
returns table (scan_id uuid, finding_count integer, critical_count integer, high_count integer, medium_count integer,
  low_count integer, info_count integer, host_count integer, live_count integer, risk_score integer)
language sql stable
set search_path = public, pg_temp
as $$
  with recent as materialized (
    select id, created_at from public.scans where status = 'running'
    union (select id, created_at from public.scans where finished_at is not null and status in ('done', 'failed') order by finished_at desc, id limit 60)
  ), f as (
    select x.scan_id, count(*)::integer total,
           (count(*) filter (where x.open and x.severity = 'Critical'))::integer c, (count(*) filter (where x.open and x.severity = 'High'))::integer h,
           (count(*) filter (where x.open and x.severity = 'Medium'))::integer m, (count(*) filter (where x.open and x.severity = 'Low'))::integer l,
           (count(*) filter (where x.open and x.severity = 'Info'))::integer i,
           least(100, sum(public.finding_risk_weight(x.severity, x.status::text, x.source, x.verification, x.tags))) risk
    from (select *, status not in ('Fixed', 'False Positive', 'Accepted Risk') open from public.findings
          where scan_id = any (array(select id from recent))) x group by x.scan_id
  ), h as (
    select x.scan_id, count(*)::integer total, (count(*) filter (where x.status = 'Live'))::integer live, coalesce(max(x.risk_score), 0) risk
    from public.hosts x where x.scan_id = any (array(select id from recent)) group by x.scan_id
  )
  select r.id, coalesce(f.total, 0), coalesce(f.c, 0), coalesce(f.h, 0), coalesce(f.m, 0), coalesce(f.l, 0), coalesce(f.i, 0),
         coalesce(h.total, 0), coalesce(h.live, 0), least(100, greatest(coalesce(h.risk, 0), coalesce(f.risk, 0)))::integer
  from recent r left join f on f.scan_id = r.id left join h on h.scan_id = r.id
  order by r.created_at desc;
$$;

-- "findings" is everything on record and "resolved" the closed part; the
-- severity counts are open findings only (open_critical and open_high repeat two of them).
create or replace function public.get_target_stats(p_target_id uuid default null)
returns jsonb
language sql stable security definer
set search_path = public, pg_temp
as $$
  with h as (
    select target_id, count(*)::integer hosts, count(*) filter (where status = 'Live')::integer live_hosts, coalesce(max(risk_score), 0) host_risk,
      jsonb_build_object('Critical', count(*) filter (where exploitability = 'Critical'), 'High', count(*) filter (where exploitability = 'High'),
        'Medium', count(*) filter (where exploitability = 'Medium'), 'Low', count(*) filter (where exploitability = 'Low'),
        'Info', count(*) filter (where exploitability = 'Info')) likelihood
    from public.hosts where p_target_id is null or target_id = p_target_id group by target_id
  ), f as (
    select target_id, count(*)::integer findings,
      count(*) filter (where open and severity = 'Critical')::integer critical, count(*) filter (where open and severity = 'High')::integer high,
      count(*) filter (where open and severity = 'Medium')::integer medium, count(*) filter (where open and severity = 'Low')::integer low,
      count(*) filter (where open and severity = 'Info')::integer info, count(*) filter (where not open)::integer resolved,
      least(100, sum(public.finding_risk_weight(severity, status::text, source, verification, tags)))::integer risk
    from (select target_id, severity, status, source, verification, tags,
                 status not in ('Fixed', 'False Positive', 'Accepted Risk') open
          from public.findings where p_target_id is null or target_id = p_target_id) x
    group by target_id
  )
  select case when not public.recon_is_member() then '[]'::jsonb else coalesce(jsonb_agg(jsonb_build_object(
    'target_id', t.id, 'hosts', coalesce(h.hosts, 0), 'live_hosts', coalesce(h.live_hosts, 0),
    'likelihood', coalesce(h.likelihood, '{}'::jsonb), 'findings', coalesce(f.findings, 0),
    'critical', coalesce(f.critical, 0), 'high', coalesce(f.high, 0), 'medium', coalesce(f.medium, 0),
    'low', coalesce(f.low, 0), 'info', coalesce(f.info, 0), 'resolved', coalesce(f.resolved, 0),
    'open_critical', coalesce(f.critical, 0), 'open_high', coalesce(f.high, 0),
    'risk_score', greatest(coalesce(h.host_risk, 0), coalesce(f.risk, 0)))), '[]'::jsonb) end
  from public.targets t left join h on h.target_id = t.id left join f on f.target_id = t.id
  where p_target_id is null or t.id = p_target_id;
$$;

revoke all on function public.finding_risk_weight(public.severity_t, text, text, text, text[]), public._queue_order(),
  public.get_dashboard_data(), public.get_scan_lifecycle(), public.get_scan_summaries(), public.get_target_stats(uuid) from public, anon;
grant execute on function public.finding_risk_weight(public.severity_t, text, text, text, text[]), public._queue_order(),
  public.get_dashboard_data(), public.get_scan_lifecycle(), public.get_scan_summaries(), public.get_target_stats(uuid) to authenticated, service_role;

notify pgrst, 'reload schema';
