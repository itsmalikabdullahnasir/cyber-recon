-- On the full data set, saving one finding hashed every row (4 s) and the export
-- needed 23 s, while signed-in requests are cut off after 8 s.

-- 1. One definition of a finding's group id, with an index on it.
create or replace function public.finding_group_id(p_cve text, p_title text, p_host uuid, p_url text)
returns text
language sql
immutable parallel safe
set search_path = public
as $function$
  select md5(jsonb_build_array(coalesce(nullif(p_cve, ''), p_title), p_host::text, coalesce(p_url, ''))::text);
$function$;

create index if not exists findings_group_id_idx
  on public.findings (public.finding_group_id(cve_id, title, host_id, affected_url));

-- 2. Security definer with its own owner check: row level security would stop
-- Postgres from using the index above.
create or replace function public.update_findings_groups(
  p_group_ids text[], p_status text default null, p_priority text default null,
  p_notes text default null, p_assigned_to text default null)
returns integer
language plpgsql
security definer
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

  update public.findings f
  set status = coalesce(p_status::public.finding_status_t, f.status),
      finding_priority = coalesce(p_priority, f.finding_priority),
      finding_notes = case when p_notes is null then f.finding_notes else nullif(trim(p_notes), '') end,
      assigned_to = case when p_assigned_to is null then f.assigned_to else nullif(trim(p_assigned_to), '') end
  where public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = any (p_group_ids)
    and (public.recon_is_admin() or f.owner_id = auth.uid());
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
revoke execute on function public.update_findings_groups(text[], text, text, text, text) from public, anon;
grant execute on function public.update_findings_groups(text[], text, text, text, text) to authenticated, service_role;

create or replace function public.set_finding_sla(p_group_id text, p_due_at timestamptz)
returns integer
language plpgsql
security definer
set search_path = public
as $function$
declare
  updated_count integer;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  update public.findings f
  set sla_due_at = p_due_at
  where public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = p_group_id
    and (public.recon_is_admin() or f.owner_id = auth.uid());
  get diagnostics updated_count = row_count;
  if updated_count > 0 then
    insert into public.audit_logs (actor_id, actor_email, action, metadata)
    values (auth.uid(), coalesce(auth.jwt() ->> 'email', 'analyst@team'), 'set_finding_sla',
      jsonb_build_object('group_id', p_group_id, 'due_at', p_due_at, 'updated', updated_count));
  end if;
  return updated_count;
end;
$function$;
revoke execute on function public.set_finding_sla(text, timestamptz) from public, anon;

create or replace function public.get_finding_comments(p_group_id text default null)
returns jsonb
language sql
stable security definer
set search_path = public
as $function$
  select coalesce(jsonb_agg(to_jsonb(c) order by c.created_at desc), '[]'::jsonb)
  from public.findings f
  join public.finding_comments c on c.finding_id = f.id
  where p_group_id is not null
    and (public.recon_is_admin() or f.owner_id = auth.uid())
    and public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = p_group_id;
$function$;
revoke execute on function public.get_finding_comments(text) from public, anon;

-- 3. The export is read in pages. Long texts are only looked up for the page's rows.
drop function if exists public.get_findings_export(text, text, boolean, text, text, text, text);
create or replace function public.get_findings_export(
  p_search text default null, p_severity text default null, p_unresolved_only boolean default true,
  p_status text default null, p_priority text default null, p_recurrence text default null, p_assignee text default null,
  p_offset integer default 0, p_limit integer default 5000)
returns jsonb
language sql
stable security definer
set search_path = public
as $function$
  with params as (
    select nullif(trim(p_search), '') search_text, nullif(trim(p_severity), '') severity_filter,
           nullif(trim(p_status), '') status_filter, nullif(trim(p_priority), '') priority_filter,
           nullif(trim(p_assignee), '') assignee_filter, auth.uid() current_uid,
           (coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') in ('admin','analyst')) is_admin
  ), base as (
    select f.id, coalesce(nullif(f.cve_id, ''), f.title) finding_key, f.host_id, f.affected_url, f.cvss,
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
      'sla_due_at', f.sla_due_at, 'remediation', f.remediation, 'target_name', t.name, 'target_domain', t.domain,
      'host_ip', h.ip, 'host_hostname', h.hostname, 'affected_url', f.affected_url,
      'occurrence_count', k.seen_count, 'first_seen_at', k.first_seen_at, 'last_seen_at', k.last_seen_at)
    order by k.sev desc, k.last_seen_at desc, k.finding_key, k.host_id, k.affected_url), '[]'::jsonb)
  from page_keys k
  join public.findings f on f.id = k.newest_id
  left join public.targets t on t.id = f.target_id
  left join public.hosts h on h.id = f.host_id;
$function$;
revoke execute on function public.get_findings_export(text, text, boolean, text, text, text, text, integer, integer) from public, anon;
grant execute on function public.get_findings_export(text, text, boolean, text, text, text, text, integer, integer) to authenticated, service_role;

notify pgrst, 'reload schema';
