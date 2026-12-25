-- The findings list and its export, now shared by the whole team, with the new
-- columns and an optional group filter. 'Accepted Risk' counts as closed.
-- A longer argument list would be a second overload next to the old one, and
-- the API cannot choose between two, so the old signatures go first.
set local lock_timeout = '4s';

drop function if exists public.get_findings_groups(text, text, boolean, text, integer, integer, text, text, text, text);
drop function if exists public.get_findings_export(text, text, boolean, text, text, text, text, integer, integer);

create or replace function public.get_findings_groups(p_search text DEFAULT NULL::text, p_severity text DEFAULT NULL::text, p_unresolved_only boolean DEFAULT true, p_sort text DEFAULT 'severity'::text, p_page integer DEFAULT 1, p_page_size integer DEFAULT 25, p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_recurrence text DEFAULT NULL::text, p_assignee text DEFAULT NULL::text, p_target_id uuid DEFAULT NULL::uuid)
 returns jsonb
 language sql
 stable security definer
 set search_path = public, pg_temp
 set statement_timeout TO '30000'
AS $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           nullif(trim(p_status), '') status_filter, nullif(trim(p_priority), '') priority_filter,
           nullif(trim(p_assignee), '') assignee_filter,
           greatest(1, least(coalesce(p_page, 1), 10000)) page_number,
           greatest(1, least(coalesce(p_page_size, 25), 100)) page_size,
           public.recon_is_member() is_member
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.cvss,
           coalesce(f.first_seen_at, f.created_at) first_seen, coalesce(f.last_seen_at, f.created_at) last_seen,
           greatest(f.occurrence_count, 1) seen_count,
           case f.severity::text when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end sev
    from public.findings f cross join params p
    where p.is_member and (p_target_id is null or f.target_id = p_target_id)
      and (p.severity_filter is null or f.severity::text = p.severity_filter)
      -- Choosing a status shows it, even when "unresolved only" is on.
      and case when p.status_filter is not null then f.status::text = p.status_filter
               else not coalesce(p_unresolved_only, true) or f.status not in ('Fixed', 'False Positive', 'Accepted Risk') end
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
      l.finding_priority, l.finding_notes, l.assigned_to, l.sla_due_at, l.tags,
      l.verification, l.verification_note, l.verified_at, l.accepted_until, l.accepted_reason, l.suppressed_by_rule,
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

create or replace function public.get_findings_export(p_search text DEFAULT NULL::text, p_severity text DEFAULT NULL::text, p_unresolved_only boolean DEFAULT true, p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_recurrence text DEFAULT NULL::text, p_assignee text DEFAULT NULL::text, p_offset integer DEFAULT 0, p_limit integer DEFAULT 5000, p_target_id uuid DEFAULT NULL::uuid)
 returns jsonb
 language sql
 stable security definer
 set search_path = public, pg_temp
 set statement_timeout TO '30000'
AS $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           nullif(trim(p_status), '') status_filter, nullif(trim(p_priority), '') priority_filter,
           nullif(trim(p_assignee), '') assignee_filter,
           public.recon_is_member() is_member
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.cvss,
           coalesce(f.first_seen_at, f.created_at) first_seen, coalesce(f.last_seen_at, f.created_at) last_seen,
           greatest(f.occurrence_count, 1) seen_count,
           case f.severity::text when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end sev
    from public.findings f cross join params p
    where p.is_member and (p_target_id is null or f.target_id = p_target_id)
      and (p.severity_filter is null or f.severity::text = p.severity_filter)
      and case when p.status_filter is not null then f.status::text = p.status_filter
               else not coalesce(p_unresolved_only, true) or f.status not in ('Fixed', 'False Positive', 'Accepted Risk') end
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
  ), page_keys as materialized (
    select finding_key, host_id, affected_url, max(last_seen) last_seen_at, min(first_seen) first_seen_at,
           max(cvss) cvss, max(sev) sev, sum(seen_count)::integer seen_count,
           (array_agg(id order by last_seen desc, id))[1] newest_id
    from base group by finding_key, host_id, affected_url
    having p_recurrence is null or p_recurrence not in ('recurring', 'new')
        or (sum(seen_count) > 1) = (p_recurrence = 'recurring')
    order by max(sev) desc, max(last_seen) desc, finding_key, host_id, affected_url
    limit greatest(1, least(coalesce(p_limit, 5000), 5000)) offset greatest(0, coalesce(p_offset, 0))
  )
  select coalesce(jsonb_agg(jsonb_build_object(
      'group_id', public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url),
      'title', f.title, 'severity', (array['Info','Low','Medium','High','Critical'])[k.sev], 'status', f.status,
      'cve_id', f.cve_id, 'cvss', k.cvss, 'finding_priority', f.finding_priority, 'assigned_to', f.assigned_to,
      'sla_due_at', f.sla_due_at, 'tags', f.tags, 'verification', f.verification,
      'verification_note', f.verification_note, 'verified_at', f.verified_at, 'accepted_until', f.accepted_until,
      'accepted_reason', f.accepted_reason, 'suppressed_by_rule', f.suppressed_by_rule, 'remediation', f.remediation, 'target_name', t.name, 'target_domain', t.domain,
      'host_ip', h.ip, 'host_hostname', h.hostname, 'affected_url', f.affected_url,
      'occurrence_count', k.seen_count, 'first_seen_at', k.first_seen_at, 'last_seen_at', k.last_seen_at)
    order by k.sev desc, k.last_seen_at desc, k.finding_key, k.host_id, k.affected_url), '[]'::jsonb)
  from page_keys k
  join public.findings f on f.id = k.newest_id
  left join public.targets t on t.id = f.target_id
  left join public.hosts h on h.id = f.host_id;
$function$;

revoke all on function public.get_findings_groups(text, text, boolean, text, integer, integer, text, text, text, text, uuid),
  public.get_findings_export(text, text, boolean, text, text, text, text, integer, integer, uuid) from public, anon;
grant execute on function public.get_findings_groups(text, text, boolean, text, integer, integer, text, text, text, text, uuid),
  public.get_findings_export(text, text, boolean, text, text, text, text, integer, integer, uuid) to authenticated, service_role;

-- The older list function keeps its body; only its idea of "closed" changes.
do $$
begin
  execute replace(pg_get_functiondef('public.get_findings_page(text,text,boolean,text,integer,integer)'::regprocedure),
    $q$('Fixed', 'False Positive')$q$, $q$('Fixed', 'False Positive', 'Accepted Risk')$q$);
end
$$;
revoke all on function public.get_findings_page(text, text, boolean, text, integer, integer) from public, anon;
grant execute on function public.get_findings_page(text, text, boolean, text, integer, integer) to authenticated, service_role;

notify pgrst, 'reload schema';
