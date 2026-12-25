-- Looking after the system: is the worker alive, daily numbers, clean-up, and
-- the database check on the Operations page.
set local lock_timeout = '4s';

create or replace function public.get_worker_status()
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare v public.worker_heartbeats;
begin
  perform public._require_member();
  select * into v from public.worker_heartbeats order by at desc limit 1;
  return jsonb_build_object('online', coalesce(v.at > now() - interval '3 minutes', false), 'last_seen', v.at, 'info', coalesce(v.info, '{}'::jsonb));
end;
$$;

-- Today's numbers per group. Safe to run several times a day: the last run counts.
create or replace function public.record_daily_metrics()
returns integer
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare v_count integer;
begin
  insert into public.metrics_daily (day, target_id, open_by_severity, new_findings, fixed_findings, live_hosts, subdomains)
  select current_date, t.id, coalesce(f.open_by_severity, '{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}'::jsonb),
    coalesce(f.new_findings, 0), coalesce(f.fixed_findings, 0), coalesce(h.live, 0), coalesce(s.n, 0)
  from public.targets t
  left join (
    select target_id, count(*) filter (where created_at >= current_date) new_findings,
      count(*) filter (where status = 'Fixed' and status_changed_at >= current_date) fixed_findings,
      jsonb_build_object('Critical', count(*) filter (where open and severity = 'Critical'), 'High', count(*) filter (where open and severity = 'High'),
        'Medium', count(*) filter (where open and severity = 'Medium'), 'Low', count(*) filter (where open and severity = 'Low'),
        'Info', count(*) filter (where open and severity = 'Info')) open_by_severity
    from (select target_id, severity, status, created_at, status_changed_at, status not in ('Fixed', 'False Positive', 'Accepted Risk') open from public.findings) x
    group by target_id) f on f.target_id = t.id
  left join (select target_id, count(*) live from public.hosts where status = 'Live' group by target_id) h on h.target_id = t.id
  left join (select target_id, count(*) n from public.subdomains group by target_id) s on s.target_id = t.id
  on conflict (day, target_id) do update set open_by_severity = excluded.open_by_severity, new_findings = excluded.new_findings,
    fixed_findings = excluded.fixed_findings, live_hosts = excluded.live_hosts, subdomains = excluded.subdomains;
  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

-- At most 5,000 rows per table and call. "more" says that another call is needed.
create or replace function public.recon_prune()
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare v_logs integer; v_history integer; v_events integer; v_notes integer;
begin
  delete from public.scan_logs where id in (select id from public.scan_logs where created_at < now() - interval '90 days' limit 5000);
  get diagnostics v_logs = row_count;
  delete from public.host_history where id in (select id from public.host_history where captured_at < now() - interval '90 days' limit 5000);
  get diagnostics v_history = row_count;
  delete from public.asset_events where id in (select id from public.asset_events where created_at < now() - interval '90 days' limit 5000);
  get diagnostics v_events = row_count;
  delete from public.notifications where id in (select id from public.notifications where read and created_at < now() - interval '30 days' limit 5000);
  get diagnostics v_notes = row_count;
  return jsonb_build_object('scan_logs', v_logs, 'host_history', v_history, 'asset_events', v_events, 'notifications', v_notes,
    'more', greatest(v_logs, v_history, v_events, v_notes) = 5000);
end;
$$;

create or replace function public.get_database_health()
returns jsonb
language sql stable
set search_path = public, pg_temp
as $$
  with checks as (
    select c.name, to_regprocedure('public.' || c.sig) is not null ready from (values
      ('get_dashboard_data', 'get_dashboard_data()'),
      ('get_target_stats', 'get_target_stats(uuid)'),
      ('finding_group_id', 'finding_group_id(text,text,uuid,text)'),
      ('get_findings_groups', 'get_findings_groups(text,text,boolean,text,integer,integer,text,text,text,text,uuid)'),
      ('get_findings_export', 'get_findings_export(text,text,boolean,text,text,text,text,integer,integer,uuid)'),
      ('update_findings_groups', 'update_findings_groups(text[],text,text,text,text,text,timestamptz,uuid[])'),
      ('get_scan_history', 'get_scan_history(uuid)'),
      ('get_finding_comments', 'get_finding_comments(text)'),
      ('set_finding_sla', 'set_finding_sla(text,timestamptz,uuid)'),
      ('get_team_members', 'get_team_members()'),
      ('enqueue_scans', 'enqueue_scans(uuid,text,text[],jsonb,uuid,integer)'),
      ('claim_scan', 'claim_scan(text,text[],text[],integer)'),
      ('upsert_findings', 'upsert_findings(jsonb)'),
      ('delete_target', 'delete_target(uuid,boolean)'),
      ('search_all', 'search_all(text,integer)')
    ) c(name, sig)
    union all
    select t.name, to_regclass('public.' || t.name) is not null from (values
      ('scan_logs'), ('finding_comments'), ('host_history'), ('team_members'), ('endpoints'), ('asset_events'), ('worker_heartbeats')) t(name)
    union all
    -- An index that failed half-way exists but is not valid.
    select i.name, exists (select 1 from pg_index x where x.indexrelid = to_regclass('public.' || i.name) and x.indisvalid) from (values
      ('hosts_target_ip_uidx'), ('subdomains_target_name_uidx'), ('findings_stable_fingerprint_key'), ('findings_unkeyed_place_idx')) i(name)
    union all
    select 'finding_dedupe_key', exists (select 1 from pg_attribute where attrelid = to_regclass('public.findings') and attname = 'dedupe_key' and not attisdropped)
  )
  select jsonb_build_object(
    'schema_version', '20261225001750', 'checked_at', now(), 'ready', bool_and(ready),
    'checks', jsonb_agg(jsonb_build_object('name', name, 'ready', ready) order by name),
    -- Files to apply by hand, in order. Not "db push": the live history does not match the files.
    'migration_checklist', case when bool_and(ready) then '[]'::jsonb else jsonb_build_array(
      '20261225000700 to 20261225001750, in order', '20261225001800 and 20261225001850, one statement at a time') end)
  from checks;
$$;

revoke all on function public.record_daily_metrics(), public.recon_prune() from public, anon, authenticated;
grant execute on function public.record_daily_metrics(), public.recon_prune() to service_role;
revoke all on function public.get_worker_status(), public.get_database_health(), public.get_findings_data_quality() from public, anon;
grant execute on function public.get_worker_status(), public.get_database_health(), public.get_findings_data_quality() to authenticated, service_role;

notify pgrst, 'reload schema';
