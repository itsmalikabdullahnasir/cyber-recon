-- Schema of the live database before the 2026-12-25 overhaul migrations (000600 and later).
-- Generated from a catalogue dump: structure only, no rows. For tests and for building a new project:
-- run this on an empty Supabase project, then the files in migrations/ from 20261225000600 on.
-- It needs what Supabase provides: schema auth, the roles anon, authenticated and service_role.
create extension if not exists pgcrypto;
create extension if not exists pg_trgm with schema public;
set check_function_bodies = off;

create type public.attack_vector_t as enum ('Network', 'Web', 'Wireless', 'Social', 'Physical', 'Cloud', 'API', 'Mobile');
create type public.finding_status_t as enum ('New', 'Confirmed', 'Reported', 'Fixed', 'False Positive');
create type public.host_status_t as enum ('Live', 'Down', 'Filtered');
create type public.likelihood_t as enum ('Info', 'Low', 'Medium', 'High', 'Critical');
create type public.priority_t as enum ('None', 'Low', 'Medium', 'High', 'Critical');
create type public.scope_t as enum ('In Scope', 'Out of Scope');
create type public.severity_t as enum ('Info', 'Low', 'Medium', 'High', 'Critical');
create type public.target_status_t as enum ('Not Started', 'Recon', 'Testing', 'Reporting', 'Done');

create table public.findings (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  host_id uuid,
  title text not null,
  type text,
  severity public.severity_t default 'Info'::severity_t not null,
  status public.finding_status_t default 'New'::finding_status_t not null,
  evidence text,
  remediation text,
  found_by text,
  created_at timestamptz default now() not null,
  cvss numeric,
  cwe text,
  affected_url text,
  fix_priority public.priority_t default 'None'::priority_t not null,
  tags text[],
  scan_id uuid,
  subdomain_id uuid,
  cve_id text,
  source text,
  fingerprint text,
  finding_priority text,
  finding_notes text,
  assigned_to text,
  first_seen_at timestamptz,
  last_seen_at timestamptz,
  occurrence_count integer default 1 not null,
  owner_id uuid default auth.uid(),
  sla_due_at timestamptz
);
alter table public.findings set (autovacuum_analyze_scale_factor=0.02,autovacuum_vacuum_scale_factor=0.05);
create table public.subdomains (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  name text not null,
  ip text,
  status text default 'Unknown'::text not null,
  ports text,
  services text,
  discovered_by text,
  created_at timestamptz default now() not null,
  scan_id uuid,
  resolved_ips text[],
  is_cdn boolean,
  cdn_name text,
  url text,
  http_status integer,
  http_title text,
  webserver text,
  tech text[],
  asn text,
  last_seen timestamptz
);
alter table public.subdomains set (autovacuum_analyze_scale_factor=0.02,autovacuum_vacuum_scale_factor=0.05);
create table public.scans (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  input text not null,
  mode text not null,
  status text default 'queued'::text not null,
  stage text,
  stages jsonb default '{}'::jsonb not null,
  error text,
  requested_by uuid default auth.uid() not null,
  requested_by_email text,
  created_at timestamptz default now() not null,
  started_at timestamptz,
  finished_at timestamptz,
  profile_id uuid,
  pipeline jsonb,
  last_stage_at timestamptz,
  total_stages integer default 0 not null,
  completed_stages integer default 0 not null,
  retry_count integer default 0 not null,
  max_retries integer default 3 not null,
  priority integer default 0 not null,
  worker_heartbeat_at timestamptz,
  duration_seconds integer,
  hosts_discovered integer default 0 not null,
  findings_created integer default 0 not null,
  findings_updated integer default 0 not null,
  findings_resolved integer default 0 not null
);
alter table public.scans set (autovacuum_analyze_scale_factor=0.02,autovacuum_vacuum_scale_factor=0.05);
create table public.hosts (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  ip text not null,
  status public.host_status_t default 'Live'::host_status_t not null,
  open_ports text,
  services text,
  os_guess text,
  exploitability public.likelihood_t default 'Info'::likelihood_t not null,
  notes text,
  last_scanned date,
  checked_by text,
  created_at timestamptz default now() not null,
  vulnerability_count integer default 0,
  banners text,
  attack_vector public.attack_vector_t,
  hostname text,
  http_title text,
  ssl_info text,
  scan_id uuid,
  is_cdn boolean,
  cdn_name text,
  asn text,
  tech text[],
  ports jsonb,
  waf text,
  dirs jsonb,
  tls_findings jsonb,
  risk_score integer,
  origin_ips text[]
);
alter table public.hosts set (autovacuum_analyze_scale_factor=0.02,autovacuum_vacuum_scale_factor=0.05);
create table public.notifications (
  id uuid default gen_random_uuid() not null,
  user_email text not null,
  title text not null,
  message text not null,
  read boolean default false not null,
  target_id uuid,
  created_at timestamptz default now() not null
);
alter table public.notifications set (autovacuum_analyze_scale_factor=0.05);
create table public.host_history (
  id uuid default gen_random_uuid() not null,
  host_id uuid not null,
  target_id uuid not null,
  ip text not null,
  status text,
  open_ports text,
  services text,
  tech text[],
  risk_score integer,
  captured_at timestamptz default now() not null
);
alter table public.host_history set (autovacuum_analyze_scale_factor=0.05);
create table public.activities (
  id uuid default gen_random_uuid() not null,
  target_id uuid,
  host_id uuid,
  user_name text,
  action text not null,
  detail text,
  created_at timestamptz default now() not null
);
alter table public.activities set (autovacuum_analyze_scale_factor=0.05);
create table public.scope_entries (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  kind text not null,
  value text not null,
  note text,
  created_by uuid default auth.uid(),
  created_at timestamptz default now() not null
);
create table public.engagement_group_members (
  id uuid default gen_random_uuid() not null,
  group_id uuid not null,
  value text not null,
  kind text not null,
  created_at timestamptz default now() not null,
  created_by uuid default auth.uid()
);
create table public.scan_logs (
  id uuid default gen_random_uuid() not null,
  scan_id uuid not null,
  level text default 'info'::text not null,
  stage text,
  message text not null,
  metadata jsonb default '{}'::jsonb not null,
  created_at timestamptz default now() not null
);
alter table public.scan_logs set (autovacuum_analyze_scale_factor=0.05);
create table public.audit_logs (
  id uuid default gen_random_uuid() not null,
  actor_id uuid default auth.uid(),
  actor_email text,
  action text not null,
  target_id uuid,
  metadata jsonb default '{}'::jsonb not null,
  created_at timestamptz default now() not null
);
create table public.dashboard_totals_cache (
  id integer default 1 not null,
  refreshed_at timestamptz default now() not null,
  targets integer default 0 not null,
  hosts integer default 0 not null,
  live_hosts integer default 0 not null,
  findings integer default 0 not null,
  critical_high integer default 0 not null,
  scans integer default 0 not null,
  active_scans integer default 0 not null,
  sev_critical integer default 0 not null,
  sev_high integer default 0 not null,
  sev_medium integer default 0 not null,
  sev_low integer default 0 not null,
  sev_info integer default 0 not null
);
create table public.targets (
  id uuid default gen_random_uuid() not null,
  name text not null,
  category text default 'University'::text not null,
  domain text,
  ip_range text,
  scope public.scope_t default 'In Scope'::scope_t not null,
  status public.target_status_t default 'Not Started'::target_status_t not null,
  owner text,
  created_at timestamptz default now() not null,
  description text,
  priority public.priority_t default 'None'::priority_t not null,
  methodology text,
  tags text[],
  updated_at timestamptz default now() not null,
  is_console boolean default false not null,
  notes text
);
create table public.web_screenshots (
  id uuid default gen_random_uuid() not null,
  target_id uuid not null,
  subdomain_id uuid,
  scan_id uuid,
  hostname text not null,
  url text not null,
  page_type text not null,
  image_path text not null,
  byte_size integer,
  captured_at timestamptz default now() not null
);
create table public.pipeline_profiles (
  id uuid default gen_random_uuid() not null,
  name text not null,
  description text,
  modules jsonb default '[]'::jsonb not null,
  is_builtin boolean default false not null,
  owner uuid default auth.uid(),
  created_at timestamptz default now() not null,
  updated_at timestamptz default now() not null
);
create table public.finding_comments (
  id uuid default gen_random_uuid() not null,
  finding_id uuid not null,
  author_id uuid default auth.uid() not null,
  author_email text,
  body text not null,
  created_at timestamptz default now() not null
);

CREATE OR REPLACE FUNCTION public._refresh_totals_on_scan_finish()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
  if (new.status in ('done','failed') and (old.status is distinct from new.status)) then
    perform public.refresh_dashboard_totals();
  end if;
  return new;
end;
$function$;

CREATE OR REPLACE FUNCTION public.add_finding_comment(p_finding_id uuid, p_body text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  comment_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if nullif(trim(p_body), '') is null or length(trim(p_body)) > 5000 then
    raise exception 'Comment must contain 1 to 5000 characters';
  end if;
  if not (public.recon_is_admin() or exists (
    select 1 from public.findings f where f.id = p_finding_id and f.owner_id = auth.uid()
  )) then
    raise exception 'Finding is not accessible';
  end if;
  insert into public.finding_comments(finding_id, author_id, author_email, body)
  values (p_finding_id, auth.uid(), coalesce(auth.jwt() ->> 'email', 'analyst@team'), trim(p_body))
  returning id into comment_id;

  insert into public.audit_logs(actor_id, actor_email, action, metadata)
  values (auth.uid(), coalesce(auth.jwt() ->> 'email', 'analyst@team'), 'add_finding_comment',
    jsonb_build_object('finding_id', p_finding_id, 'comment_id', comment_id));

  return comment_id;
end;
$function$;

CREATE OR REPLACE FUNCTION public.cancel_queued_scans(p_preview boolean DEFAULT false)
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
declare changed integer;
begin
  if p_preview then
    select count(*) into changed from public.scans where requested_by = auth.uid() and status = 'queued';
    return changed;
  end if;
  update public.scans set status = 'failed', error = 'cancelled by user', finished_at = now()
  where requested_by = auth.uid() and status = 'queued';
  get diagnostics changed = row_count;
  return changed;
end;
$function$;

CREATE OR REPLACE FUNCTION public.cancel_scan(p_scan_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
  update public.scans
  set status = 'failed', error = 'cancelled by user', finished_at = now()
  where id = p_scan_id and (public.recon_is_admin() or requested_by = auth.uid())
    and status in ('queued', 'running');
  return found;
end;
$function$;

CREATE OR REPLACE FUNCTION public.capture_host_history()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
  if (
    new.status     is distinct from old.status     or
    new.open_ports is distinct from old.open_ports or
    new.services   is distinct from old.services   or
    new.tech       is distinct from old.tech       or
    new.risk_score is distinct from old.risk_score
  ) then
    insert into public.host_history(host_id, target_id, ip, status, open_ports, services, tech, risk_score)
    values (new.id, new.target_id, new.ip, new.status::text,
            new.open_ports, new.services, new.tech, new.risk_score);
  end if;
  return new;
end;
$function$;

CREATE OR REPLACE FUNCTION public.clear_old_scans(p_days integer DEFAULT 7, p_preview boolean DEFAULT false)
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
declare
  changed integer;
  cutoff timestamptz := now() - make_interval(days => greatest(1, least(coalesce(p_days, 7), 3650)));
begin
  if p_preview then
    select count(*) into changed from public.scans
    where requested_by = auth.uid() and status in ('done', 'failed') and created_at < cutoff;
    return changed;
  end if;
  delete from public.scans
  where requested_by = auth.uid() and status in ('done', 'failed') and created_at < cutoff;
  get diagnostics changed = row_count;
  return changed;
end;
$function$;

CREATE OR REPLACE FUNCTION public.finding_group_id(p_cve text, p_title text, p_host uuid, p_url text)
 RETURNS text
 LANGUAGE sql
 IMMUTABLE PARALLEL SAFE
 SET search_path TO 'public'
AS $function$
  select md5(jsonb_build_array(coalesce(nullif(p_cve, ''), p_title), p_host::text, coalesce(p_url, ''))::text);
$function$;

CREATE OR REPLACE FUNCTION public.get_dashboard_data()
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_database_health()
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
  with checks as (
    select * from (values
      ('get_dashboard_data',   to_regprocedure('public.get_dashboard_data()') is not null),
      ('get_findings_groups',  to_regprocedure('public.get_findings_groups(text,text,boolean,text,integer,integer)') is not null),
      ('get_findings_export',  to_regprocedure('public.get_findings_export(text,text,boolean)') is not null),
      ('get_scan_history',     to_regprocedure('public.get_scan_history(uuid)') is not null),
      ('get_finding_comments', to_regprocedure('public.get_finding_comments(text)') is not null),
      ('set_finding_sla',      to_regprocedure('public.set_finding_sla(text,timestamptz)') is not null),
      ('get_team_members',     to_regprocedure('public.get_team_members()') is not null),
      ('scan_logs',            to_regclass('public.scan_logs') is not null),
      ('finding_comments',     to_regclass('public.finding_comments') is not null),
      ('host_history',         to_regclass('public.host_history') is not null),
      ('finding_fingerprint',  exists (select 1 from pg_attribute a
        join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
        where n.nspname='public' and c.relname='findings' and a.attname='fingerprint' and not a.attisdropped)),
      ('finding_sla',          exists (select 1 from pg_attribute a
        join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
        where n.nspname='public' and c.relname='findings' and a.attname='sla_due_at' and not a.attisdropped)),
      ('worker_heartbeat',     exists (select 1 from pg_attribute a
        join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
        where n.nspname='public' and c.relname='scans' and a.attname='worker_heartbeat_at' and not a.attisdropped))
    ) as required(name, ready)
  )
  select jsonb_build_object(
    'schema_version', '20261109000400',
    'checked_at', now(), 'ready', bool_and(ready),
    'checks', coalesce(jsonb_agg(jsonb_build_object('name', name, 'ready', ready) order by name), '[]'::jsonb),
    'migration_checklist', jsonb_build_array(
      '20261108001700_finding_comments_host_history.sql',
      '20261109000200_fix_dashboard_findings_performance.sql',
      '20261109000400_emergency_disk_io_fix.sql'
    )
  ) from checks;
$function$;

CREATE OR REPLACE FUNCTION public.get_finding_comments(p_group_id text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select coalesce(jsonb_agg(to_jsonb(c) order by c.created_at desc), '[]'::jsonb)
  from public.findings f
  join public.finding_comments c on c.finding_id = f.id
  where p_group_id is not null
    and (public.recon_is_admin() or f.owner_id = auth.uid())
    and public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = p_group_id;
$function$;

CREATE OR REPLACE FUNCTION public.get_findings_data_quality()
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
  with sample as (
    select f.id, f.host_id, f.target_id, f.affected_url, f.scan_id,
           f.fingerprint, f.created_at, f.last_seen_at, f.cve_id, f.title, f.assigned_to
    from public.findings f order by f.created_at desc limit 5000
  ),
  ranked as (
    select s.*,
      (s.host_id   is not null) as has_host,
      (s.target_id is not null) as has_target,
      (nullif(trim(coalesce(s.affected_url,'')), '') is not null) as has_url,
      (s.scan_id   is not null) as has_scan,
      row_number() over (
        partition by target_id, host_id, coalesce(affected_url,''), coalesce(cve_id,''), title
        order by created_at, id
      ) dup_rank
    from sample s
  ),
  metrics as (
    select
      count(*)::integer                                                        sampled,
      count(*) filter (where has_host and has_target and has_url and has_scan)::integer complete,
      count(*) filter (where not has_host or not has_target or not has_url or not has_scan)::integer incomplete,
      count(*) filter (where fingerprint is null or fingerprint = '')::integer missing_fingerprint,
      count(*) filter (where created_at < now() - interval '90 days'
        and coalesce(last_seen_at, created_at) < now() - interval '30 days')::integer stale,
      count(*) filter (where dup_rank > 1)::integer                           duplicates,
      count(*) filter (where assigned_to is null or trim(assigned_to) = '')::integer unassigned,
      (select count(*) from public.findings)::integer                         total
    from ranked
  )
  select jsonb_build_object(
    'total', total, 'complete', complete, 'incomplete', incomplete,
    'missing_fingerprint', missing_fingerprint, 'stale', stale, 'duplicates', duplicates,
    'unassigned', unassigned, 'sampled', sampled,
    'score', case when sampled = 0 then 100
                  else round(complete * 100.0 / sampled)::integer end
  ) from metrics;
$function$;

CREATE OR REPLACE FUNCTION public.get_findings_export(p_search text DEFAULT NULL::text, p_severity text DEFAULT NULL::text, p_unresolved_only boolean DEFAULT true, p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_recurrence text DEFAULT NULL::text, p_assignee text DEFAULT NULL::text, p_offset integer DEFAULT 0, p_limit integer DEFAULT 5000)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_findings_groups(p_search text DEFAULT NULL::text, p_severity text DEFAULT NULL::text, p_unresolved_only boolean DEFAULT true, p_sort text DEFAULT 'severity'::text, p_page integer DEFAULT 1, p_page_size integer DEFAULT 25, p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_recurrence text DEFAULT NULL::text, p_assignee text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
 SET statement_timeout TO '30000'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_findings_page(p_search text DEFAULT NULL::text, p_severity text DEFAULT NULL::text, p_unresolved_only boolean DEFAULT true, p_sort text DEFAULT 'severity'::text, p_page integer DEFAULT 1, p_page_size integer DEFAULT 50)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
  with params as (
    select
      nullif(trim(p_search), '') as search_text,
      nullif(trim(p_severity), '') as severity_filter,
      greatest(1, least(coalesce(p_page, 1), 10000)) as page_number,
      greatest(1, least(coalesce(p_page_size, 50), 100)) as page_size
  ),
  filtered as (
    select
      f.*,
      t.name as target_name,
      t.domain as target_domain,
      h.ip as host_ip,
      h.hostname as host_hostname,
      s.input as scan_input,
      s.created_at as scan_created_at
    from public.findings f
    left join public.targets t on t.id = f.target_id
    left join public.hosts h on h.id = f.host_id
    left join public.scans s on s.id = f.scan_id
    cross join params p
    where (p.severity_filter is null or f.severity::text = p.severity_filter)
      and (not coalesce(p_unresolved_only, true)
        or f.status not in ('Fixed', 'False Positive'))
      and (p.search_text is null
        or f.title ilike '%' || p.search_text || '%'
        or coalesce(f.cve_id, '') ilike '%' || p.search_text || '%'
        or coalesce(f.affected_url, '') ilike '%' || p.search_text || '%'
        or coalesce(t.name, '') ilike '%' || p.search_text || '%'
        or coalesce(t.domain, '') ilike '%' || p.search_text || '%'
        or coalesce(h.ip, '') ilike '%' || p.search_text || '%'
        or coalesce(h.hostname, '') ilike '%' || p.search_text || '%'
        or coalesce(s.input, '') ilike '%' || p.search_text || '%'
        or f.severity::text ilike '%' || p.search_text || '%')
  ),
  page_rows as (
    select f.*
    from filtered f
    order by
      case when coalesce(p_sort, 'severity') = 'severity' then
        case f.severity when 'Critical' then 5 when 'High' then 4 when 'Medium' then 3 when 'Low' then 2 else 1 end
      end desc nulls last,
      case when coalesce(p_sort, 'severity') = 'cvss' then f.cvss end desc nulls last,
      case when coalesce(p_sort, 'severity') = 'newest' then f.created_at end desc nulls last,
      f.created_at desc
    limit (select page_size from params)
    offset ((select page_number from params) - 1) * (select page_size from params)
  )
  select jsonb_build_object(
    'rows', coalesce((select jsonb_agg(to_jsonb(page_rows)) from page_rows), '[]'::jsonb),
    'total', (select count(*) from filtered),
    'page', (select page_number from params),
    'page_size', (select page_size from params)
  );
$function$;

CREATE OR REPLACE FUNCTION public.get_scan_history(p_scan_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(id uuid, target_id uuid, input text, mode text, status text, stage text, stages jsonb, error text, requested_by_email text, created_at timestamp with time zone, started_at timestamp with time zone, finished_at timestamp with time zone, retry_count integer, max_retries integer, priority integer, worker_heartbeat_at timestamp with time zone, duration_seconds integer, hosts_discovered integer, findings_created integer, findings_updated integer, findings_resolved integer, logs jsonb)
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
  select s.id, s.target_id, s.input, s.mode, s.status, s.stage, s.stages, s.error,
    s.requested_by_email, s.created_at, s.started_at, s.finished_at, s.retry_count,
    s.max_retries, s.priority, s.worker_heartbeat_at, s.duration_seconds,
    s.hosts_discovered, s.findings_created, s.findings_updated, s.findings_resolved,
    coalesce((
      select jsonb_agg(to_jsonb(l) order by l.created_at desc)
      from public.scan_logs l where l.scan_id = s.id
    ), '[]'::jsonb)
  from public.scans s
  where (public.recon_is_admin() or s.requested_by = auth.uid())
    and (p_scan_id is null or s.id = p_scan_id)
  order by s.created_at desc;
$function$;

CREATE OR REPLACE FUNCTION public.get_scan_lifecycle()
 RETURNS TABLE(scan_id uuid, lifecycle_status text, last_stage_at timestamp with time zone, total_stages integer, completed_stages integer, queue_position bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_scan_summaries()
 RETURNS TABLE(scan_id uuid, finding_count integer, critical_count integer, high_count integer, medium_count integer, low_count integer, info_count integer, host_count integer, live_count integer, risk_score integer)
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_target_stats(p_target_id uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.get_team_members()
 RETURNS TABLE(email text, display_name text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  select distinct email, split_part(email, '@', 1) as display_name
  from (
    select distinct requested_by_email as email from public.scans where requested_by_email is not null and requested_by_email != ''
    union
    select distinct actor_email as email from public.audit_logs where actor_email is not null and actor_email != ''
    union
    select distinct author_email as email from public.finding_comments where author_email is not null and author_email != ''
  ) members
  where email is not null and length(email) > 3
  order by email;
$function$;

CREATE OR REPLACE FUNCTION public.recon_is_admin()
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'public'
AS $function$
  select coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') in ('admin', 'analyst');
$function$;

CREATE OR REPLACE FUNCTION public.refresh_dashboard_totals()
 RETURNS void
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  insert into public.dashboard_totals_cache (
    id, refreshed_at, targets, hosts, live_hosts, findings, critical_high,
    scans, active_scans, sev_critical, sev_high, sev_medium, sev_low, sev_info
  )
  select 1, now(),
    (select count(*) from public.targets  where is_console = false),
    (select count(*) from public.hosts),
    (select count(*) from public.hosts    where status = 'Live'),
    (select count(*) from public.findings),
    (select count(*) from public.findings where severity in ('Critical','High')),
    (select count(*) from public.scans),
    (select count(*) from public.scans    where status in ('queued','running')),
    (select count(*) from public.findings where severity = 'Critical'),
    (select count(*) from public.findings where severity = 'High'),
    (select count(*) from public.findings where severity = 'Medium'),
    (select count(*) from public.findings where severity = 'Low'),
    (select count(*) from public.findings where severity = 'Info')
  on conflict (id) do update set
    refreshed_at = excluded.refreshed_at, targets = excluded.targets,
    hosts = excluded.hosts, live_hosts = excluded.live_hosts,
    findings = excluded.findings, critical_high = excluded.critical_high,
    scans = excluded.scans, active_scans = excluded.active_scans,
    sev_critical = excluded.sev_critical, sev_high = excluded.sev_high,
    sev_medium = excluded.sev_medium, sev_low = excluded.sev_low,
    sev_info = excluded.sev_info;
$function$;

CREATE OR REPLACE FUNCTION public.retry_failed_scans(p_preview boolean DEFAULT false)
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO 'public'
AS $function$
declare ids uuid[];
begin
  select coalesce(array_agg(id), '{}') into ids from public.scans
  where requested_by = auth.uid() and status = 'failed'
    and coalesce(finished_at, created_at) > now() - interval '7 days'
    and coalesce(error, '') !~* 'cancel|stopped|deleted'
    and retry_count < max_retries;
  if not p_preview then
    update public.scans
    set status = 'queued', error = null, stage = null, stages = '{}'::jsonb,
        started_at = null, finished_at = null, retry_count = retry_count + 1
    where id = any (ids);
  end if;
  return cardinality(ids);
end;
$function$;

CREATE OR REPLACE FUNCTION public.retry_scan(p_scan_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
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
$function$;

CREATE OR REPLACE FUNCTION public.rls_auto_enable()
 RETURNS event_trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  cmd record;
BEGIN
  FOR cmd IN
    SELECT *
    FROM pg_event_trigger_ddl_commands()
    WHERE command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
      AND object_type IN ('table','partitioned table')
  LOOP
     IF cmd.schema_name IS NOT NULL AND cmd.schema_name IN ('public') AND cmd.schema_name NOT IN ('pg_catalog','information_schema') AND cmd.schema_name NOT LIKE 'pg_toast%' AND cmd.schema_name NOT LIKE 'pg_temp%' THEN
      BEGIN
        EXECUTE format('alter table if exists %s enable row level security', cmd.object_identity);
        RAISE LOG 'rls_auto_enable: enabled RLS on %', cmd.object_identity;
      EXCEPTION
        WHEN OTHERS THEN
          RAISE LOG 'rls_auto_enable: failed to enable RLS on %', cmd.object_identity;
      END;
     ELSE
        RAISE LOG 'rls_auto_enable: skip % (either system schema or not in enforced list: %.)', cmd.object_identity, cmd.schema_name;
     END IF;
  END LOOP;
END;
$function$;

CREATE OR REPLACE FUNCTION public.set_finding_sla(p_group_id text, p_due_at timestamp with time zone)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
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

CREATE OR REPLACE FUNCTION public.set_scan_priority(p_scan_id uuid, p_priority integer)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
  if p_priority is null or p_priority < 0 or p_priority > 100 then
    raise exception 'Priority must be between 0 and 100';
  end if;
  update public.scans
  set priority = p_priority
  where id = p_scan_id
    and (public.recon_is_admin() or requested_by = auth.uid())
    and status = 'queued';
  return found;
end;
$function$;

CREATE OR REPLACE FUNCTION public.update_findings_group(p_group_id text, p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_notes text DEFAULT NULL::text, p_assigned_to text DEFAULT NULL::text)
 RETURNS integer
 LANGUAGE sql
 SET search_path TO 'public'
AS $function$
  select public.update_findings_groups(array[p_group_id], p_status, p_priority, p_notes, p_assigned_to);
$function$;

CREATE OR REPLACE FUNCTION public.update_findings_groups(p_group_ids text[], p_status text DEFAULT NULL::text, p_priority text DEFAULT NULL::text, p_notes text DEFAULT NULL::text, p_assigned_to text DEFAULT NULL::text)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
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

revoke all on function public._refresh_totals_on_scan_finish() from public, anon, authenticated;
grant execute on function public._refresh_totals_on_scan_finish() to service_role;
revoke all on function public.add_finding_comment(p_finding_id uuid, p_body text) from public, anon, authenticated;
grant execute on function public.add_finding_comment(p_finding_id uuid, p_body text) to authenticated, service_role;
revoke all on function public.cancel_queued_scans(p_preview boolean) from public, anon, authenticated;
grant execute on function public.cancel_queued_scans(p_preview boolean) to authenticated, service_role;
revoke all on function public.cancel_scan(p_scan_id uuid) from public, anon, authenticated;
grant execute on function public.cancel_scan(p_scan_id uuid) to authenticated, service_role;
revoke all on function public.capture_host_history() from public, anon, authenticated;
grant execute on function public.capture_host_history() to service_role;
revoke all on function public.clear_old_scans(p_days integer, p_preview boolean) from public, anon, authenticated;
grant execute on function public.clear_old_scans(p_days integer, p_preview boolean) to authenticated, service_role;
revoke all on function public.finding_group_id(p_cve text, p_title text, p_host uuid, p_url text) from public, anon, authenticated;
grant execute on function public.finding_group_id(p_cve text, p_title text, p_host uuid, p_url text) to anon, authenticated, service_role;
revoke all on function public.get_dashboard_data() from public, anon, authenticated;
grant execute on function public.get_dashboard_data() to anon, authenticated, service_role;
revoke all on function public.get_database_health() from public, anon, authenticated;
grant execute on function public.get_database_health() to anon, authenticated, service_role;
revoke all on function public.get_finding_comments(p_group_id text) from public, anon, authenticated;
grant execute on function public.get_finding_comments(p_group_id text) to authenticated, service_role;
revoke all on function public.get_findings_data_quality() from public, anon, authenticated;
grant execute on function public.get_findings_data_quality() to anon, authenticated, service_role;
revoke all on function public.get_findings_export(p_search text, p_severity text, p_unresolved_only boolean, p_status text, p_priority text, p_recurrence text, p_assignee text, p_offset integer, p_limit integer) from public, anon, authenticated;
grant execute on function public.get_findings_export(p_search text, p_severity text, p_unresolved_only boolean, p_status text, p_priority text, p_recurrence text, p_assignee text, p_offset integer, p_limit integer) to authenticated, service_role;
revoke all on function public.get_findings_groups(p_search text, p_severity text, p_unresolved_only boolean, p_sort text, p_page integer, p_page_size integer, p_status text, p_priority text, p_recurrence text, p_assignee text) from public, anon, authenticated;
grant execute on function public.get_findings_groups(p_search text, p_severity text, p_unresolved_only boolean, p_sort text, p_page integer, p_page_size integer, p_status text, p_priority text, p_recurrence text, p_assignee text) to authenticated, service_role;
revoke all on function public.get_findings_page(p_search text, p_severity text, p_unresolved_only boolean, p_sort text, p_page integer, p_page_size integer) from public, anon, authenticated;
grant execute on function public.get_findings_page(p_search text, p_severity text, p_unresolved_only boolean, p_sort text, p_page integer, p_page_size integer) to anon, authenticated, service_role;
revoke all on function public.get_scan_history(p_scan_id uuid) from public, anon, authenticated;
grant execute on function public.get_scan_history(p_scan_id uuid) to anon, authenticated, service_role;
revoke all on function public.get_scan_lifecycle() from public, anon, authenticated;
grant execute on function public.get_scan_lifecycle() to anon, authenticated, service_role;
revoke all on function public.get_scan_summaries() from public, anon, authenticated;
grant execute on function public.get_scan_summaries() to anon, authenticated, service_role;
revoke all on function public.get_target_stats(p_target_id uuid) from public, anon, authenticated;
grant execute on function public.get_target_stats(p_target_id uuid) to authenticated, service_role;
revoke all on function public.get_team_members() from public, anon, authenticated;
grant execute on function public.get_team_members() to authenticated, service_role;
revoke all on function public.recon_is_admin() from public, anon, authenticated;
grant execute on function public.recon_is_admin() to anon, authenticated, service_role;
revoke all on function public.refresh_dashboard_totals() from public, anon, authenticated;
grant execute on function public.refresh_dashboard_totals() to service_role;
revoke all on function public.retry_failed_scans(p_preview boolean) from public, anon, authenticated;
grant execute on function public.retry_failed_scans(p_preview boolean) to authenticated, service_role;
revoke all on function public.retry_scan(p_scan_id uuid) from public, anon, authenticated;
grant execute on function public.retry_scan(p_scan_id uuid) to authenticated, service_role;
revoke all on function public.rls_auto_enable() from public, anon, authenticated;
grant execute on function public.rls_auto_enable() to service_role;
revoke all on function public.set_finding_sla(p_group_id text, p_due_at timestamp with time zone) from public, anon, authenticated;
grant execute on function public.set_finding_sla(p_group_id text, p_due_at timestamp with time zone) to authenticated, service_role;
revoke all on function public.set_scan_priority(p_scan_id uuid, p_priority integer) from public, anon, authenticated;
grant execute on function public.set_scan_priority(p_scan_id uuid, p_priority integer) to authenticated, service_role;
revoke all on function public.update_findings_group(p_group_id text, p_status text, p_priority text, p_notes text, p_assigned_to text) from public, anon, authenticated;
grant execute on function public.update_findings_group(p_group_id text, p_status text, p_priority text, p_notes text, p_assigned_to text) to authenticated, service_role;
revoke all on function public.update_findings_groups(p_group_ids text[], p_status text, p_priority text, p_notes text, p_assigned_to text) from public, anon, authenticated;
grant execute on function public.update_findings_groups(p_group_ids text[], p_status text, p_priority text, p_notes text, p_assigned_to text) to authenticated, service_role;

alter table public.activities add constraint activities_pkey PRIMARY KEY (id);
alter table public.audit_logs add constraint audit_logs_pkey PRIMARY KEY (id);
alter table public.dashboard_totals_cache add constraint dashboard_totals_cache_pkey PRIMARY KEY (id);
alter table public.engagement_group_members add constraint engagement_group_members_pkey PRIMARY KEY (id);
alter table public.finding_comments add constraint finding_comments_pkey PRIMARY KEY (id);
alter table public.findings add constraint findings_pkey PRIMARY KEY (id);
alter table public.host_history add constraint host_history_pkey PRIMARY KEY (id);
alter table public.hosts add constraint hosts_pkey PRIMARY KEY (id);
alter table public.notifications add constraint notifications_pkey PRIMARY KEY (id);
alter table public.pipeline_profiles add constraint pipeline_profiles_pkey PRIMARY KEY (id);
alter table public.scan_logs add constraint scan_logs_pkey PRIMARY KEY (id);
alter table public.scans add constraint scans_pkey PRIMARY KEY (id);
alter table public.scope_entries add constraint scope_entries_pkey PRIMARY KEY (id);
alter table public.subdomains add constraint subdomains_pkey PRIMARY KEY (id);
alter table public.targets add constraint targets_pkey PRIMARY KEY (id);
alter table public.web_screenshots add constraint web_screenshots_pkey PRIMARY KEY (id);
alter table public.engagement_group_members add constraint engagement_group_members_group_id_value_key UNIQUE (group_id, value);
alter table public.scope_entries add constraint scope_entries_target_id_kind_value_key UNIQUE (target_id, kind, value);
alter table public.audit_logs add constraint audit_logs_action_check CHECK (((length(action) >= 1) AND (length(action) <= 100)));
alter table public.dashboard_totals_cache add constraint dashboard_totals_cache_id_check CHECK ((id = 1));
alter table public.engagement_group_members add constraint engagement_group_members_kind_check CHECK ((kind = ANY (ARRAY['domain'::text, 'ip'::text])));
alter table public.finding_comments add constraint finding_comments_body_check CHECK (((length(TRIM(BOTH FROM body)) >= 1) AND (length(TRIM(BOTH FROM body)) <= 5000)));
alter table public.findings add constraint findings_finding_priority_check CHECK ((finding_priority = ANY (ARRAY['None'::text, 'Low'::text, 'Medium'::text, 'High'::text, 'Critical'::text])));
alter table public.pipeline_profiles add constraint pipeline_profiles_name_check CHECK (((length(name) >= 1) AND (length(name) <= 120)));
alter table public.scan_logs add constraint scan_logs_level_check CHECK ((level = ANY (ARRAY['info'::text, 'warning'::text, 'error'::text])));
alter table public.scans add constraint scans_mode_check CHECK ((mode = ANY (ARRAY['passive'::text, 'full'::text, 'enrich'::text])));
alter table public.scans add constraint scans_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'done'::text, 'failed'::text])));
alter table public.scope_entries add constraint scope_entries_kind_check CHECK ((kind = ANY (ARRAY['domain'::text, 'wildcard'::text, 'ip'::text, 'cidr'::text])));
alter table public.scope_entries add constraint scope_entries_value_check CHECK (((length(value) >= 1) AND (length(value) <= 255)));
alter table public.web_screenshots add constraint web_screenshots_page_type_check CHECK ((page_type = ANY (ARRAY['login'::text, 'dashboard'::text, 'public'::text])));
alter table public.activities add constraint activities_host_id_fkey FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE SET NULL;
alter table public.activities add constraint activities_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.audit_logs add constraint audit_logs_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL;
alter table public.engagement_group_members add constraint engagement_group_members_group_id_fkey FOREIGN KEY (group_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.finding_comments add constraint finding_comments_finding_id_fkey FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE;
alter table public.findings add constraint findings_host_id_fkey FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE SET NULL;
alter table public.findings add constraint findings_scan_id_fkey FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL;
alter table public.findings add constraint findings_subdomain_id_fkey FOREIGN KEY (subdomain_id) REFERENCES subdomains(id) ON DELETE SET NULL;
alter table public.findings add constraint findings_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.host_history add constraint host_history_host_id_fkey FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE;
alter table public.host_history add constraint host_history_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.hosts add constraint hosts_scan_id_fkey FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL;
alter table public.hosts add constraint hosts_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.notifications add constraint notifications_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL;
alter table public.scan_logs add constraint scan_logs_scan_id_fkey FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE;
alter table public.scans add constraint scans_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES pipeline_profiles(id) ON DELETE SET NULL;
alter table public.scans add constraint scans_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.scope_entries add constraint scope_entries_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.subdomains add constraint subdomains_scan_id_fkey FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL;
alter table public.subdomains add constraint subdomains_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;
alter table public.web_screenshots add constraint web_screenshots_scan_id_fkey FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL;
alter table public.web_screenshots add constraint web_screenshots_subdomain_id_fkey FOREIGN KEY (subdomain_id) REFERENCES subdomains(id) ON DELETE SET NULL;
alter table public.web_screenshots add constraint web_screenshots_target_id_fkey FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE;

CREATE INDEX activities_created_at_idx ON public.activities USING btree (created_at DESC);
CREATE INDEX activities_host_id_idx ON public.activities USING btree (host_id);
CREATE INDEX activities_target_id_idx ON public.activities USING btree (target_id);
CREATE INDEX audit_logs_created_at_idx ON public.audit_logs USING btree (created_at DESC);
CREATE INDEX audit_logs_target_idx ON public.audit_logs USING btree (target_id, created_at DESC);
CREATE INDEX engagement_group_members_group_idx ON public.engagement_group_members USING btree (group_id, created_at DESC);
CREATE INDEX finding_comments_finding_idx ON public.finding_comments USING btree (finding_id, created_at DESC);
CREATE INDEX findings_created_idx ON public.findings USING btree (created_at DESC);
CREATE INDEX findings_cve_trgm_idx ON public.findings USING gin (cve_id gin_trgm_ops);
CREATE INDEX findings_fingerprint_idx ON public.findings USING btree (fingerprint);
CREATE INDEX findings_group_id_idx ON public.findings USING btree (finding_group_id(cve_id, title, host_id, affected_url));
CREATE INDEX findings_group_lookup_idx ON public.findings USING btree (host_id, severity, status);
CREATE INDEX findings_group_page_idx ON public.findings USING btree (host_id, affected_url, created_at DESC);
CREATE INDEX findings_host_id_idx ON public.findings USING btree (host_id);
CREATE INDEX findings_owner_idx ON public.findings USING btree (owner_id);
CREATE INDEX findings_scan_id_idx ON public.findings USING btree (scan_id);
CREATE INDEX findings_severity_idx ON public.findings USING btree (severity);
CREATE INDEX findings_severity_status_idx ON public.findings USING btree (severity, status);
CREATE UNIQUE INDEX findings_stable_fingerprint_key ON public.findings USING btree (fingerprint);
CREATE INDEX findings_status_idx ON public.findings USING btree (status);
CREATE INDEX findings_subdomain_id_idx ON public.findings USING btree (subdomain_id);
CREATE INDEX findings_target_created_at_idx ON public.findings USING btree (target_id, created_at DESC);
CREATE INDEX findings_target_id_id_idx ON public.findings USING btree (target_id, id);
CREATE INDEX findings_target_totals_idx ON public.findings USING btree (target_id, owner_id, severity, status);
CREATE INDEX findings_title_trgm_idx ON public.findings USING gin (title gin_trgm_ops);
CREATE INDEX findings_url_trgm_idx ON public.findings USING gin (affected_url gin_trgm_ops);
CREATE INDEX host_history_host_captured_idx ON public.host_history USING btree (host_id, captured_at DESC);
CREATE INDEX host_history_target_id_idx ON public.host_history USING btree (target_id);
CREATE INDEX hosts_scan_id_idx ON public.hosts USING btree (scan_id);
CREATE INDEX hosts_status_idx ON public.hosts USING btree (status);
CREATE INDEX hosts_target_id_id_idx ON public.hosts USING btree (target_id, id);
CREATE INDEX hosts_target_id_idx ON public.hosts USING btree (target_id);
CREATE INDEX hosts_target_ip_idx ON public.hosts USING btree (target_id, ip);
CREATE UNIQUE INDEX hosts_target_ip_uidx ON public.hosts USING btree (target_id, ip);
CREATE INDEX notifications_created_at_idx ON public.notifications USING btree (created_at DESC);
CREATE INDEX notifications_target_id_idx ON public.notifications USING btree (target_id);
CREATE INDEX notifications_user_email_read_idx ON public.notifications USING btree (user_email, read);
CREATE INDEX pipeline_profiles_owner_idx ON public.pipeline_profiles USING btree (owner, created_at DESC);
CREATE INDEX scan_logs_scan_created_idx ON public.scan_logs USING btree (scan_id, created_at DESC);
CREATE INDEX scans_created_at_idx ON public.scans USING btree (created_at DESC);
CREATE INDEX scans_created_status_idx ON public.scans USING btree (created_at DESC, status);
CREATE INDEX scans_owner_created_idx ON public.scans USING btree (requested_by, created_at DESC);
CREATE INDEX scans_owner_idx ON public.scans USING btree (requested_by);
CREATE INDEX scans_profile_id_idx ON public.scans USING btree (profile_id);
CREATE INDEX scans_queue_idx ON public.scans USING btree (status, priority DESC, created_at);
CREATE INDEX scans_status_created_idx ON public.scans USING btree (status, created_at DESC);
CREATE INDEX scans_status_idx ON public.scans USING btree (status);
CREATE INDEX scans_status_started_at_idx ON public.scans USING btree (status, started_at DESC);
CREATE INDEX scans_target_idx ON public.scans USING btree (target_id, created_at DESC);
CREATE INDEX scope_entries_target_idx ON public.scope_entries USING btree (target_id);
CREATE INDEX subdomains_scan_id_idx ON public.subdomains USING btree (scan_id);
CREATE INDEX subdomains_target_id_id_idx ON public.subdomains USING btree (target_id, id);
CREATE INDEX subdomains_target_id_idx ON public.subdomains USING btree (target_id);
CREATE INDEX subdomains_target_name_idx ON public.subdomains USING btree (target_id, name);
CREATE UNIQUE INDEX subdomains_target_name_uidx ON public.subdomains USING btree (target_id, name);
CREATE UNIQUE INDEX targets_one_console ON public.targets USING btree (is_console) WHERE is_console;
CREATE INDEX web_screenshots_hostname_captured_idx ON public.web_screenshots USING btree (target_id, hostname, captured_at DESC);
CREATE INDEX web_screenshots_scan_id_idx ON public.web_screenshots USING btree (scan_id);
CREATE INDEX web_screenshots_subdomain_id_idx ON public.web_screenshots USING btree (subdomain_id);
CREATE INDEX web_screenshots_target_captured_idx ON public.web_screenshots USING btree (target_id, captured_at DESC);

create or replace view public.scan_finding_summary
with (security_invoker = true)
as
select
  scan_id,
  count(*)::integer as finding_count,
  count(*) filter (where severity = 'Critical')::integer as critical_count,
  count(*) filter (where severity = 'High')::integer as high_count,
  count(*) filter (where severity = 'Medium')::integer as medium_count,
  count(*) filter (where severity = 'Low')::integer as low_count,
  count(*) filter (where severity = 'Info')::integer as info_count,
  coalesce(sum(cvss), 0)::numeric as cvss_total
from public.findings
where scan_id is not null
group by scan_id;
create or replace view public.scan_host_summary
with (security_invoker = true)
as
select
  scan_id,
  count(*)::integer as host_count,
  count(*) filter (where status = 'Live')::integer as live_count,
  coalesce(max(risk_score), 0)::integer as max_host_risk
from public.hosts
where scan_id is not null
group by scan_id;


create trigger hosts_history_snapshot AFTER INSERT or UPDATE on public.hosts for each row EXECUTE FUNCTION public.capture_host_history();
create trigger scans_refresh_totals AFTER UPDATE on public.scans for each row EXECUTE FUNCTION public._refresh_totals_on_scan_finish();

alter table public.findings enable row level security;
alter table public.subdomains enable row level security;
alter table public.scans enable row level security;
alter table public.hosts enable row level security;
alter table public.notifications enable row level security;
alter table public.host_history enable row level security;
alter table public.activities enable row level security;
alter table public.scope_entries enable row level security;
alter table public.engagement_group_members enable row level security;
alter table public.scan_logs enable row level security;
alter table public.audit_logs enable row level security;
alter table public.dashboard_totals_cache enable row level security;
alter table public.targets enable row level security;
alter table public.web_screenshots enable row level security;
alter table public.pipeline_profiles enable row level security;
alter table public.finding_comments enable row level security;
create policy "auth read activities" on public.activities for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write activities (delete)" on public.activities for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write activities (insert)" on public.activities for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write activities (update)" on public.activities for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth insert audit logs" on public.audit_logs for INSERT to public with check ((( SELECT auth.uid() AS uid) = actor_id));
create policy "auth read audit logs" on public.audit_logs for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "totals cache read" on public.dashboard_totals_cache for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read engagement members" on public.engagement_group_members for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write engagement members (delete)" on public.engagement_group_members for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write engagement members (insert)" on public.engagement_group_members for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write engagement members (update)" on public.engagement_group_members for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "finding comments insert" on public.finding_comments for INSERT to public with check (((author_id = ( SELECT auth.uid() AS uid)) AND (EXISTS ( SELECT 1
   FROM findings f
  WHERE ((f.id = finding_comments.finding_id) AND (f.owner_id = ( SELECT auth.uid() AS uid)))))));
create policy "finding comments read" on public.finding_comments for SELECT to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (EXISTS ( SELECT 1
   FROM findings f
  WHERE ((f.id = finding_comments.finding_id) AND (f.owner_id = ( SELECT auth.uid() AS uid)))))));
create policy "own findings read" on public.findings for SELECT to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (owner_id = ( SELECT auth.uid() AS uid))));
create policy "own findings write (delete)" on public.findings for DELETE to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (owner_id = ( SELECT auth.uid() AS uid))));
create policy "own findings write (insert)" on public.findings for INSERT to public with check ((( SELECT recon_is_admin() AS recon_is_admin) OR (owner_id = ( SELECT auth.uid() AS uid))));
create policy "own findings write (update)" on public.findings for UPDATE to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (owner_id = ( SELECT auth.uid() AS uid)))) with check ((( SELECT recon_is_admin() AS recon_is_admin) OR (owner_id = ( SELECT auth.uid() AS uid))));
create policy "host history read" on public.host_history for SELECT to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (EXISTS ( SELECT 1
   FROM scans s
  WHERE ((s.target_id = host_history.target_id) AND (s.requested_by = ( SELECT auth.uid() AS uid)))))));
create policy "auth read hosts" on public.hosts for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write hosts (delete)" on public.hosts for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write hosts (insert)" on public.hosts for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write hosts (update)" on public.hosts for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read notifications" on public.notifications for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write notifications (delete)" on public.notifications for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write notifications (insert)" on public.notifications for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write notifications (update)" on public.notifications for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read profiles" on public.pipeline_profiles for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write profiles (delete)" on public.pipeline_profiles for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write profiles (insert)" on public.pipeline_profiles for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write profiles (update)" on public.pipeline_profiles for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "own scan logs read" on public.scan_logs for SELECT to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (EXISTS ( SELECT 1
   FROM scans s
  WHERE ((s.id = scan_logs.scan_id) AND (s.requested_by = ( SELECT auth.uid() AS uid)))))));
create policy "own scans delete" on public.scans for DELETE to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (requested_by = ( SELECT auth.uid() AS uid))));
create policy "own scans insert" on public.scans for INSERT to public with check ((requested_by = ( SELECT auth.uid() AS uid)));
create policy "own scans read" on public.scans for SELECT to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (requested_by = ( SELECT auth.uid() AS uid))));
create policy "own scans update" on public.scans for UPDATE to public using ((( SELECT recon_is_admin() AS recon_is_admin) OR (requested_by = ( SELECT auth.uid() AS uid)))) with check ((( SELECT recon_is_admin() AS recon_is_admin) OR ((requested_by = ( SELECT auth.uid() AS uid)) AND (status = ANY (ARRAY['queued'::text, 'failed'::text])))));
create policy "auth read scope" on public.scope_entries for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write scope (delete)" on public.scope_entries for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write scope (insert)" on public.scope_entries for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write scope (update)" on public.scope_entries for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read subdomains" on public.subdomains for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write subdomains (delete)" on public.subdomains for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write subdomains (insert)" on public.subdomains for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write subdomains (update)" on public.subdomains for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read targets" on public.targets for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write targets (delete)" on public.targets for DELETE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write targets (insert)" on public.targets for INSERT to public with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth write targets (update)" on public.targets for UPDATE to public using ((( SELECT auth.role() AS role) = 'authenticated'::text)) with check ((( SELECT auth.role() AS role) = 'authenticated'::text));
create policy "auth read screenshot metadata" on public.web_screenshots for SELECT to public using ((( SELECT auth.role() AS role) = 'authenticated'::text));

grant all on public.findings to anon, authenticated, service_role;
grant all on public.subdomains to anon, authenticated, service_role;
grant all on public.scans to anon, authenticated, service_role;
grant all on public.hosts to anon, authenticated, service_role;
grant all on public.notifications to anon, authenticated, service_role;
grant all on public.host_history to anon, authenticated, service_role;
grant all on public.activities to anon, authenticated, service_role;
grant all on public.scope_entries to anon, authenticated, service_role;
grant all on public.engagement_group_members to anon, authenticated, service_role;
grant all on public.scan_logs to anon, authenticated, service_role;
grant all on public.audit_logs to anon, authenticated, service_role;
grant all on public.dashboard_totals_cache to anon, authenticated, service_role;
grant all on public.targets to anon, authenticated, service_role;
grant all on public.web_screenshots to anon, authenticated, service_role;
grant all on public.pipeline_profiles to anon, authenticated, service_role;
grant all on public.finding_comments to anon, authenticated, service_role;
grant all on public.scan_finding_summary to anon, authenticated, service_role;
grant all on public.scan_host_summary to anon, authenticated, service_role;

do $$
begin
  if not exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    create publication supabase_realtime;
  end if;
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'scans') then
    alter publication supabase_realtime add table public.scans;
  end if;
end
$$;
reset check_function_bodies;
