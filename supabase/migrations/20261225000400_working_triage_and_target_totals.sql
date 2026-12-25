-- Saving a finding's status, priority, notes or assignee has never worked: the
-- old functions mixed text with the status enum and matched on chr(0), which
-- Postgres rejects. Filters in the findings list also only covered one page, and
-- target cards were counted from the newest 200 rows instead of all of them.

-- 1. Triage. Null means "leave as it is"; an empty string clears a field.
create or replace function public.update_findings_groups(
  p_group_ids text[], p_status text default null, p_priority text default null,
  p_notes text default null, p_assigned_to text default null)
returns integer
language plpgsql
set search_path = public
as $function$
declare
  updated_count integer;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if p_group_ids is null or cardinality(p_group_ids) = 0 then
    return 0;
  end if;
  if cardinality(p_group_ids) > 200 then
    raise exception 'Update at most 200 findings at a time';
  end if;
  if p_status is not null and p_status not in ('New', 'Confirmed', 'Reported', 'Fixed', 'False Positive') then
    raise exception 'Invalid finding status';
  end if;
  if p_priority is not null and p_priority not in ('None', 'Low', 'Medium', 'High', 'Critical') then
    raise exception 'Invalid finding priority';
  end if;

  -- Row level security limits this to findings the caller may change.
  update public.findings f
  set status = coalesce(p_status::public.finding_status_t, f.status),
      finding_priority = coalesce(p_priority, f.finding_priority),
      finding_notes = case when p_notes is null then f.finding_notes else nullif(trim(p_notes), '') end,
      assigned_to = case when p_assigned_to is null then f.assigned_to else nullif(trim(p_assigned_to), '') end
  where md5(jsonb_build_array(coalesce(nullif(f.cve_id, ''), f.title), f.host_id::text,
                              coalesce(f.affected_url, ''))::text) = any (p_group_ids);
  get diagnostics updated_count = row_count;

  if updated_count > 0 then
    insert into public.audit_logs (actor_id, actor_email, action, metadata)
    values (auth.uid(), coalesce(auth.jwt() ->> 'email', 'analyst@team'), 'update_findings',
      jsonb_strip_nulls(jsonb_build_object('findings', cardinality(p_group_ids), 'status', p_status,
        'priority', p_priority, 'assigned_to', p_assigned_to, 'notes_changed', case when p_notes is not null then true end)));
  end if;
  return updated_count;
end;
$function$;

create or replace function public.update_findings_group(
  p_group_id text, p_status text default null, p_priority text default null,
  p_notes text default null, p_assigned_to text default null)
returns integer
language sql
set search_path = public
as $function$
  select public.update_findings_groups(array[p_group_id], p_status, p_priority, p_notes, p_assigned_to);
$function$;

revoke execute on function public.update_findings_groups(text[], text, text, text, text) from public, anon;
revoke execute on function public.update_findings_group(text, text, text, text, text) from public, anon;

-- 2. Findings list: every filter runs here, and the details the drawer needs are returned.
drop function if exists public.get_findings_groups(text, text, boolean, text, integer, integer);
create or replace function public.get_findings_groups(
  p_search text default null, p_severity text default null, p_unresolved_only boolean default true,
  p_sort text default 'severity', p_page integer default 1, p_page_size integer default 25,
  p_status text default null, p_priority text default null, p_recurrence text default null, p_assignee text default null)
returns jsonb
language sql
stable security definer
set search_path = public
set statement_timeout = '30000'
as $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           nullif(trim(p_status), '') status_filter, nullif(trim(p_priority), '') priority_filter,
           nullif(trim(p_assignee), '') assignee_filter,
           greatest(1, least(coalesce(p_page, 1), 10000)) page_number,
           greatest(1, least(coalesce(p_page_size, 25), 100)) page_size,
           auth.uid() current_uid,
           (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') in ('admin','analyst')) is_admin
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.cvss,
           coalesce(f.first_seen_at, f.created_at) first_seen, coalesce(f.last_seen_at, f.created_at) last_seen,
           greatest(f.occurrence_count, 1) seen_count,
           case f.severity::text when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end sev
    from public.findings f cross join params p
    where (p.is_admin or f.owner_id = p.current_uid)
      and (p.severity_filter is null or f.severity::text = p.severity_filter)
      -- Choosing a status shows it, even when "unresolved only" is on.
      and case when p.status_filter is not null then f.status::text = p.status_filter
               else not coalesce(p_unresolved_only, true) or f.status not in ('Fixed', 'False Positive') end
      and (p.priority_filter is null or coalesce(f.finding_priority, 'None') = p.priority_filter)
      and (p.assignee_filter is null
        or case when p.assignee_filter = 'Unassigned' then f.assigned_to is null else f.assigned_to = p.assignee_filter end)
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
    select finding_key, host_id, affected_url, max(last_seen) last_seen_at, min(first_seen) first_seen_at,
           max(cvss) cvss, max(sev) sev, sum(seen_count)::integer seen_count, array_agg(id) ids
    from base group by finding_key, host_id, affected_url
    having p_recurrence is null or p_recurrence not in ('recurring', 'new')
        or (sum(seen_count) > 1) = (p_recurrence = 'recurring')
  ), page_keys as materialized (
    select o.*, row_number() over () rn from (
      select k.* from keys k
      order by case when coalesce(p_sort, 'severity') = 'severity' then k.sev end desc nulls last,
               case when p_sort = 'cvss' then k.cvss end desc nulls last,
               k.last_seen_at desc, k.finding_key, k.host_id, k.affected_url
      limit (select page_size from params)
      offset (select (page_number - 1) * page_size from params)
    ) o
  ), latest as (
    -- The newest copy speaks for the group.
    select distinct on (k.rn) k.rn, f.*
    from page_keys k cross join lateral unnest(k.ids) u(id) join public.findings f on f.id = u.id
    order by k.rn, coalesce(f.last_seen_at, f.created_at) desc, f.id
  ), history as (
    select k.rn, jsonb_agg(jsonb_build_object('id', f.id, 'scan_id', f.scan_id, 'scan_input', s.input,
        'scan_created_at', s.created_at, 'source', f.source, 'status', f.status, 'cvss', f.cvss,
        'created_at', f.created_at) order by f.created_at desc) occurrences
    from page_keys k cross join lateral unnest(k.ids) u(id) join public.findings f on f.id = u.id
    left join public.scans s on s.id = f.scan_id
    group by k.rn
  ), details as (
    select k.rn, md5(jsonb_build_array(k.finding_key, k.host_id::text, coalesce(k.affected_url, ''))::text) group_id,
      k.finding_key, k.host_id, k.affected_url, l.target_id, l.title, l.cve_id,
      (array['Info','Low','Medium','High','Critical'])[k.sev] severity,
      l.status, k.cvss, l.cwe, l.evidence, l.remediation, l.source,
      l.finding_priority, l.finding_notes, l.assigned_to, l.sla_due_at,
      t.name target_name, t.domain target_domain, h.ip host_ip, h.hostname host_hostname, h.ports host_ports,
      k.seen_count occurrence_count, k.seen_count > 1 is_recurring, k.first_seen_at, k.last_seen_at, o.occurrences
    from page_keys k
    join latest l on l.rn = k.rn
    join history o on o.rn = k.rn
    left join public.targets t on t.id = l.target_id
    left join public.hosts h on h.id = l.host_id
  )
  select jsonb_build_object(
    'rows', coalesce((select jsonb_agg(to_jsonb(d) - 'rn' order by d.rn) from details d), '[]'::jsonb),
    'total', (select count(*) from keys),
    'page', (select page_number from params),
    'page_size', (select page_size from params));
$function$;
revoke execute on function public.get_findings_groups(text, text, boolean, text, integer, integer, text, text, text, text) from public, anon;
grant execute on function public.get_findings_groups(text, text, boolean, text, integer, integer, text, text, text, text) to authenticated, service_role;

-- 3. The export follows the same filters as the list.
drop function if exists public.get_findings_export(text, text, boolean);
create or replace function public.get_findings_export(
  p_search text default null, p_severity text default null, p_unresolved_only boolean default true,
  p_status text default null, p_priority text default null, p_recurrence text default null, p_assignee text default null)
returns jsonb
language sql
stable security definer
set search_path = public
set statement_timeout = '30000'
as $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           nullif(trim(p_status), '') status_filter, nullif(trim(p_priority), '') priority_filter,
           nullif(trim(p_assignee), '') assignee_filter, auth.uid() current_uid,
           (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') in ('admin','analyst')) is_admin
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.title, f.cve_id, f.cvss,
           f.status, f.finding_priority, f.assigned_to, f.sla_due_at, f.target_id, f.remediation,
           coalesce(f.first_seen_at, f.created_at) first_seen, coalesce(f.last_seen_at, f.created_at) last_seen,
           greatest(f.occurrence_count, 1) seen_count,
           case f.severity::text when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end sev
    from public.findings f cross join params p
    where (p.is_admin or f.owner_id = p.current_uid)
      and (p.severity_filter is null or f.severity::text = p.severity_filter)
      and case when p.status_filter is not null then f.status::text = p.status_filter
               else not coalesce(p_unresolved_only, true) or f.status not in ('Fixed', 'False Positive') end
      and (p.priority_filter is null or coalesce(f.finding_priority, 'None') = p.priority_filter)
      and (p.assignee_filter is null
        or case when p.assignee_filter = 'Unassigned' then f.assigned_to is null else f.assigned_to = p.assignee_filter end)
      and (p.search_text is null
        or f.title ilike '%' || p.search_text || '%'
        or f.cve_id ilike '%' || p.search_text || '%'
        or f.affected_url ilike '%' || p.search_text || '%'
        or f.target_id in (select t.id from public.targets t, params q
                           where t.name ilike '%' || q.search_text || '%' or t.domain ilike '%' || q.search_text || '%')
        or f.host_id in (select h.id from public.hosts h, params q
                         where h.ip ilike '%' || q.search_text || '%' or h.hostname ilike '%' || q.search_text || '%')
        or f.scan_id in (select s.id from public.scans s, params q where s.input ilike '%' || q.search_text || '%'))
  ), ranked as (
    select b.*,
      row_number() over (partition by finding_key, host_id, affected_url order by last_seen desc, id) rn,
      sum(seen_count) over g::integer occurrence_count, min(first_seen) over g first_seen_at,
      max(last_seen) over g last_seen_at, max(sev) over g top_sev, max(cvss) over g top_cvss
    from base b window g as (partition by finding_key, host_id, affected_url)
  ), grouped as (
    select md5(jsonb_build_array(r.finding_key, r.host_id::text, coalesce(r.affected_url, ''))::text) group_id,
      r.title, (array['Info','Low','Medium','High','Critical'])[r.top_sev] severity, r.status, r.cve_id, r.top_cvss cvss,
      r.finding_priority, r.assigned_to, r.sla_due_at, r.remediation,
      t.name target_name, t.domain target_domain, h.ip host_ip, h.hostname host_hostname, r.affected_url,
      r.occurrence_count, r.first_seen_at, r.last_seen_at, r.top_sev
    from ranked r
    left join public.targets t on t.id = r.target_id
    left join public.hosts h on h.id = r.host_id
    where r.rn = 1 and (p_recurrence is null or p_recurrence not in ('recurring', 'new')
                        or (r.occurrence_count > 1) = (p_recurrence = 'recurring'))
  )
  select coalesce(jsonb_agg(to_jsonb(g) - 'top_sev' order by g.top_sev desc, g.last_seen_at desc, g.group_id), '[]'::jsonb)
  from grouped g;
$function$;
revoke execute on function public.get_findings_export(text, text, boolean, text, text, text, text) from public, anon;
grant execute on function public.get_findings_export(text, text, boolean, text, text, text, text) to authenticated, service_role;

-- 4. True totals per target. The covering index keeps this off the big table.
create index if not exists findings_target_totals_idx on public.findings (target_id, owner_id, severity, status);
drop index if exists public.findings_target_id_idx; -- the new index starts with the same column

create or replace function public.get_target_stats(p_target_id uuid default null)
returns jsonb
language sql
stable security definer
set search_path = public
as $function$
  with me as (select auth.uid() uid, public.recon_is_admin() is_admin),
  h as (
    select target_id, count(*)::integer hosts, count(*) filter (where status = 'Live')::integer live_hosts,
      coalesce(max(risk_score), 0) host_risk,
      jsonb_build_object('Critical', count(*) filter (where exploitability = 'Critical'), 'High', count(*) filter (where exploitability = 'High'),
        'Medium', count(*) filter (where exploitability = 'Medium'), 'Low', count(*) filter (where exploitability = 'Low'),
        'Info', count(*) filter (where exploitability = 'Info')) likelihood
    from public.hosts where p_target_id is null or target_id = p_target_id group by target_id
  ), f as (
    select target_id, count(*)::integer findings,
      count(*) filter (where severity = 'Critical')::integer critical, count(*) filter (where severity = 'High')::integer high,
      count(*) filter (where severity = 'Medium')::integer medium, count(*) filter (where severity = 'Low')::integer low,
      count(*) filter (where severity = 'Info')::integer info,
      count(*) filter (where status in ('Fixed', 'False Positive'))::integer resolved,
      -- Same weights as lib/risk.ts; closed findings no longer add risk.
      least(100, sum(case when status in ('Fixed', 'False Positive') then 0 else
        case severity when 'Critical' then 40 when 'High' then 20 when 'Medium' then 8 when 'Low' then 2 else 0 end end))::integer finding_risk
    from public.findings, me
    where (me.is_admin or owner_id = me.uid) and (p_target_id is null or target_id = p_target_id)
    group by target_id
  )
  select case when (select uid from me) is null then '[]'::jsonb else coalesce(jsonb_agg(jsonb_build_object(
    'target_id', t.id, 'hosts', coalesce(h.hosts, 0), 'live_hosts', coalesce(h.live_hosts, 0),
    'likelihood', coalesce(h.likelihood, '{}'::jsonb), 'findings', coalesce(f.findings, 0),
    'critical', coalesce(f.critical, 0), 'high', coalesce(f.high, 0), 'medium', coalesce(f.medium, 0),
    'low', coalesce(f.low, 0), 'info', coalesce(f.info, 0), 'resolved', coalesce(f.resolved, 0),
    'risk_score', round(0.5 * coalesce(h.host_risk, 0) + 0.5 * coalesce(f.finding_risk, 0))::integer)), '[]'::jsonb) end
  from public.targets t left join h on h.target_id = t.id left join f on f.target_id = t.id
  where p_target_id is null or t.id = p_target_id;
$function$;
revoke execute on function public.get_target_stats(uuid) from public, anon;
grant execute on function public.get_target_stats(uuid) to authenticated, service_role;

notify pgrst, 'reload schema';
