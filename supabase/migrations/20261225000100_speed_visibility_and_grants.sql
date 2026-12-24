-- Speed, hidden findings and function access. Safe to re-run.

-- 1. RLS: evaluate auth helpers once per query instead of once per row.
--    Same rules, same access; only wrapped in a scalar sub-select.
do $$
declare p record; q text; c text;
begin
  for p in select tablename, policyname, qual, with_check from pg_policies where schemaname = 'public' loop
    if coalesce(p.qual, '') || coalesce(p.with_check, '') ~* 'select\s+(auth\.|(public\.)?recon_is_admin)' then
      continue;
    end if;
    q := replace(replace(replace(p.qual, 'auth.role()', '(select auth.role())'), 'auth.uid()', '(select auth.uid())'),
                 'recon_is_admin()', '(select public.recon_is_admin())');
    c := replace(replace(replace(p.with_check, 'auth.role()', '(select auth.role())'), 'auth.uid()', '(select auth.uid())'),
                 'recon_is_admin()', '(select public.recon_is_admin())');
    execute format('alter policy %I on public.%I', p.policyname, p.tablename)
      || case when q is null then '' else ' using (' || q || ')' end
      || case when c is null then '' else ' with check (' || c || ')' end;
  end loop;
end $$;

create index if not exists scans_owner_created_idx on public.scans (requested_by, created_at desc);

-- 2. The worker did not set findings.owner_id, so RLS hid those rows from everyone.
--    Same rule as 20261108001300: a finding belongs to whoever requested its scan.
update public.findings f
set owner_id = s.requested_by
from public.scans s
where f.owner_id is null and f.scan_id = s.id;

-- 3. SECURITY DEFINER functions must not be callable without signing in.
do $$
declare f record;
begin
  for f in select oid::regprocedure sig, proname from pg_proc
           where pronamespace = 'public'::regnamespace and prosecdef and prorettype <> 'event_trigger'::regtype loop
    execute format('revoke execute on function %s from public, anon', f.sig);
    if f.proname in ('refresh_dashboard_totals', '_refresh_totals_on_scan_finish', 'capture_host_history') then
      execute format('revoke execute on function %s from authenticated', f.sig);
    else
      execute format('grant execute on function %s to authenticated', f.sig);
    end if;
    execute format('grant execute on function %s to service_role', f.sig);
  end loop;
end $$;

-- 4. Dashboard: one pass for the queue, and restore the activity chart series
--    (dropped by 20261109000400, which left the chart empty).
create or replace function public.get_dashboard_data()
returns jsonb language sql stable set search_path = public
as $function$
  select jsonb_build_object(
    'targets', coalesce((
      select jsonb_agg(to_jsonb(t) order by t.created_at desc)
      from (select id, name, category, domain, ip_range, scope, status, created_at, is_console
            from public.targets order by created_at desc limit 200) t), '[]'::jsonb),
    'hosts', coalesce((
      select jsonb_agg(to_jsonb(h))
      from (select id, target_id, ip, status, exploitability, hostname, scan_id
            from public.hosts limit 200) h), '[]'::jsonb),
    'findings', coalesce((
      select jsonb_agg(to_jsonb(f) order by f.created_at desc)
      from (select id, target_id, title, severity, created_at, scan_id, cve_id
            from public.findings order by created_at desc limit 200) f), '[]'::jsonb),
    'activities', coalesce((
      select jsonb_agg(to_jsonb(a) order by a.created_at desc)
      from (select id, target_id, host_id, user_name, action, detail, created_at
            from public.activities order by created_at desc limit 20) a), '[]'::jsonb),
    'scans', coalesce((
      select jsonb_agg(to_jsonb(s) order by s.created_at desc)
      from (select id, target_id, input, mode, status, stage, stages, error, requested_by_email,
                   created_at, started_at, finished_at, profile_id, pipeline, priority,
                   retry_count, max_retries, worker_heartbeat_at
            from public.scans order by created_at desc limit 40) s), '[]'::jsonb),
    'running_scan', (
      select to_jsonb(s)
      from (select id, target_id, input, mode, status, stage, stages, error, requested_by_email,
                   created_at, started_at, finished_at, profile_id, pipeline, worker_heartbeat_at
            from public.scans where status = 'running' order by started_at desc limit 1) s),
    'queue', (
      select jsonb_build_object(
        'queued',  count(*) filter (where status = 'queued'),
        'running', count(*) filter (where status = 'running'),
        'done',    count(*) filter (where status = 'done'),
        'failed',  count(*) filter (where status = 'failed'))
      from public.scans),
    'scan_series', coalesce((
      select jsonb_agg(coalesce(s.cnt, 0) order by gs.h)
      from generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') gs(h)
      left join (select date_trunc('hour', created_at) h, count(*)::integer cnt from public.scans
                 where created_at >= date_trunc('hour', now()) - interval '23 hours' group by 1) s on s.h = gs.h), '[]'::jsonb),
    'scan_activity', coalesce((
      select jsonb_agg(jsonb_build_object('date', gs.d::date, 'queued', coalesce(s.queued, 0), 'running', coalesce(s.running, 0),
                                          'done', coalesce(s.done, 0), 'failed', coalesce(s.failed, 0)) order by gs.d)
      from generate_series(date_trunc('day', now()) - interval '29 days', date_trunc('day', now()), interval '1 day') gs(d)
      left join (select date_trunc('day', created_at) d,
                        count(*) filter (where status = 'queued') queued, count(*) filter (where status = 'running') running,
                        count(*) filter (where status = 'done') done, count(*) filter (where status = 'failed') failed
                 from public.scans where created_at >= date_trunc('day', now()) - interval '29 days' group by 1) s on s.d = gs.d), '[]'::jsonb),
    'scan_activity_24h', coalesce((
      select jsonb_agg(jsonb_build_object('date', gs.h, 'queued', coalesce(s.queued, 0), 'running', coalesce(s.running, 0),
                                          'done', coalesce(s.done, 0), 'failed', coalesce(s.failed, 0)) order by gs.h)
      from generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') gs(h)
      left join (select date_trunc('hour', created_at) h,
                        count(*) filter (where status = 'queued') queued, count(*) filter (where status = 'running') running,
                        count(*) filter (where status = 'done') done, count(*) filter (where status = 'failed') failed
                 from public.scans where created_at >= date_trunc('hour', now()) - interval '23 hours' group by 1) s on s.h = gs.h), '[]'::jsonb),
    'totals', (
      select jsonb_build_object(
        'targets', targets, 'hosts', hosts, 'live_hosts', live_hosts, 'findings', findings,
        'critical_findings', critical_high, 'scans', scans, 'active_scans', active_scans,
        'severity', jsonb_build_object('Critical', sev_critical, 'High', sev_high, 'Medium', sev_medium,
                                       'Low', sev_low, 'Info', sev_info))
      from public.dashboard_totals_cache limit 1)
  );
$function$;

-- 5. The dashboard shows at most 40 scans; look those up by index instead of
--    summarising every finding ever saved.
create or replace function public.get_scan_summaries()
returns table(scan_id uuid, finding_count integer, critical_count integer, high_count integer, medium_count integer,
              low_count integer, info_count integer, host_count integer, live_count integer, risk_score integer)
language sql stable set search_path = public
as $function$
  with recent as materialized (
    select id, created_at from public.scans
    where requested_by = (select auth.uid()) order by created_at desc limit 60
  ), f as (
    select x.scan_id, count(*)::integer total,
           (count(*) filter (where x.severity = 'Critical'))::integer c, (count(*) filter (where x.severity = 'High'))::integer h,
           (count(*) filter (where x.severity = 'Medium'))::integer m, (count(*) filter (where x.severity = 'Low'))::integer l,
           (count(*) filter (where x.severity = 'Info'))::integer i
    from public.findings x where x.scan_id = any (array(select id from recent)) group by x.scan_id
  ), h as (
    select x.scan_id, count(*)::integer total, (count(*) filter (where x.status = 'Live'))::integer live,
           coalesce(max(x.risk_score), 0) risk
    from public.hosts x where x.scan_id = any (array(select id from recent)) group by x.scan_id
  )
  select r.id, coalesce(f.total, 0), coalesce(f.c, 0), coalesce(f.h, 0), coalesce(f.m, 0), coalesce(f.l, 0), coalesce(f.i, 0),
         coalesce(h.total, 0), coalesce(h.live, 0),
         least(100, round(0.5 * coalesce(h.risk, 0) + 0.5 * least(100,
           coalesce(f.c, 0) * 40 + coalesce(f.h, 0) * 20 + coalesce(f.m, 0) * 8 + coalesce(f.l, 0) * 2)))::integer
  from recent r left join f on f.scan_id = r.id left join h on h.scan_id = r.id
  order by r.created_at desc;
$function$;

-- Queue position now counts queued scans only.
create or replace function public.get_scan_lifecycle()
returns table(scan_id uuid, lifecycle_status text, last_stage_at timestamptz, total_stages integer,
              completed_stages integer, queue_position bigint)
language sql stable set search_path = public
as $function$
  with q as (
    select id, row_number() over (order by priority desc, created_at, id) pos
    from public.scans where status = 'queued' and requested_by = (select auth.uid())
  )
  select s.id,
    case when s.status = 'running' and coalesce(s.last_stage_at, s.started_at, s.created_at) < now() - interval '30 minutes' then 'stalled'
         when s.status = 'failed' and s.error ilike '%cancel%' then 'cancelled'
         when s.status = 'done' then 'completed'
         else s.status end,
    s.last_stage_at, s.total_stages, s.completed_stages, q.pos
  from (select * from public.scans where requested_by = (select auth.uid()) order by created_at desc limit 200) s
  left join q on q.id = s.id
  order by s.created_at desc;
$function$;

-- 6. Findings workbench: group on findings alone, then join details for the
--    visible page only. Also keeps the requested sort order in the result.
create or replace function public.get_findings_groups(
  p_search text default null, p_severity text default null, p_unresolved_only boolean default true,
  p_sort text default 'severity', p_page integer default 1, p_page_size integer default 25)
returns jsonb language sql stable security definer
set search_path = public set statement_timeout to '30000'
as $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           greatest(1, least(coalesce(p_page, 1), 10000)) page_number,
           greatest(1, least(coalesce(p_page_size, 25), 100)) page_size,
           auth.uid() current_uid,
           (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') in ('admin','analyst')) is_admin
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.created_at, f.cvss,
           case f.severity::text when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end sev
    from public.findings f cross join params p
    where (p.is_admin or f.owner_id = p.current_uid)
      and (p.severity_filter is null or f.severity::text = p.severity_filter)
      and (not coalesce(p_unresolved_only, true) or f.status not in ('Fixed', 'False Positive'))
      and (p.search_text is null
        or f.title ilike '%' || p.search_text || '%'
        or f.cve_id ilike '%' || p.search_text || '%'
        or f.affected_url ilike '%' || p.search_text || '%'
        or f.target_id in (select t.id from public.targets t, params q
                           where t.name ilike '%' || q.search_text || '%' or t.domain ilike '%' || q.search_text || '%')
        or f.host_id in (select h.id from public.hosts h, params q
                         where h.ip ilike '%' || q.search_text || '%' or h.hostname ilike '%' || q.search_text || '%')
        or f.scan_id in (select s.id from public.scans s, params q where s.input ilike '%' || q.search_text || '%'))
  ), keys as materialized (
    select finding_key, host_id, affected_url, max(created_at) last_seen_at, min(created_at) first_seen_at,
           max(cvss) cvss, max(sev) sev, array_agg(id) ids
    from base group by finding_key, host_id, affected_url
  ), page_keys as materialized (
    select o.*, row_number() over () rn from (
      select k.* from keys k
      order by case when coalesce(p_sort, 'severity') = 'severity' then k.sev end desc nulls last,
               case when p_sort = 'cvss' then k.cvss end desc nulls last,
               k.last_seen_at desc, k.finding_key, k.host_id, k.affected_url
      limit (select page_size from params)
      offset (select (page_number - 1) * page_size from params)
    ) o
  ), details as (
    select k.rn,
      md5(jsonb_build_array(k.finding_key, k.host_id::text, coalesce(k.affected_url, ''))::text) group_id,
      k.finding_key, k.host_id, k.affected_url, max(f.title) title, max(f.cve_id) cve_id,
      (array['Info','Low','Medium','High','Critical'])[k.sev] severity,
      (array_agg(f.status order by f.created_at desc))[1] status, k.cvss,
      (array_agg(f.cwe order by f.created_at desc))[1] cwe,
      max(t.name) target_name, max(t.domain) target_domain, max(h.ip) host_ip, max(h.hostname) host_hostname,
      (array_agg(h.ports order by f.created_at desc))[1] host_ports,
      count(*)::integer occurrence_count, count(*) > 1 is_recurring, k.first_seen_at, k.last_seen_at,
      jsonb_agg(jsonb_build_object('id', f.id, 'scan_id', f.scan_id, 'scan_input', s.input, 'scan_created_at', s.created_at,
        'source', f.source, 'status', f.status, 'cvss', f.cvss, 'created_at', f.created_at) order by f.created_at desc) occurrences
    from page_keys k
    cross join lateral unnest(k.ids) u(id)
    join public.findings f on f.id = u.id
    left join public.targets t on t.id = f.target_id
    left join public.hosts h on h.id = f.host_id
    left join public.scans s on s.id = f.scan_id
    group by k.rn, k.finding_key, k.host_id, k.affected_url, k.sev, k.cvss, k.first_seen_at, k.last_seen_at
  )
  select jsonb_build_object(
    'rows', coalesce((select jsonb_agg(to_jsonb(d) - 'rn' order by d.rn) from details d), '[]'::jsonb),
    'total', (select count(*) from keys),
    'page', (select page_number from params),
    'page_size', (select page_size from params));
$function$;

select public.refresh_dashboard_totals();
