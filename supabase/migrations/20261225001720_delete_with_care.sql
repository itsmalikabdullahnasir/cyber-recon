-- Deleting. Results are shared, so nobody but an admin deletes something
-- that holds another person's findings or scans.
set local lock_timeout = '4s';

create or replace function public.delete_assets(p_subdomain_ids uuid[], p_host_ids uuid[])
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare
  v_uid uuid := auth.uid(); v_admin boolean; v_subs uuid[]; v_hosts uuid[]; v_blocked text[]; v_shared integer; v_findings integer;
begin
  perform public._require_writer();
  if coalesce(cardinality(p_subdomain_ids), 0) + coalesce(cardinality(p_host_ids), 0) > 1000 then
    raise exception 'Delete at most 1,000 rows at a time.';
  end if;
  v_admin := public.recon_is_admin();
  -- Rows with other people's findings stay, and are named in the answer.
  select coalesce(array_agg(s.id) filter (where not b.theirs), '{}'), coalesce(array_agg(s.name) filter (where b.theirs), '{}')
  into v_subs, v_blocked
  from public.subdomains s cross join lateral (
    select not v_admin and exists (select 1 from public.findings f where f.subdomain_id = s.id and f.owner_id is distinct from v_uid) theirs) b
  where s.id = any (p_subdomain_ids);
  select coalesce(array_agg(h.id) filter (where not r.shared and not b.theirs), '{}'),
         v_blocked || coalesce(array_agg(h.ip) filter (where not r.shared and b.theirs), '{}'), count(*) filter (where r.shared)
  into v_hosts, v_blocked, v_shared
  from public._resolve_assets(v_subs, p_host_ids) r join public.hosts h on h.id = r.host_id cross join lateral (
    select not v_admin and exists (select 1 from public.findings f where f.host_id = h.id and f.owner_id is distinct from v_uid) theirs) b;

  delete from public.findings where host_id = any (v_hosts) or subdomain_id = any (v_subs);
  get diagnostics v_findings = row_count;
  delete from public.endpoints e using public.subdomains s where s.id = any (v_subs) and e.target_id = s.target_id and e.host = s.name;
  delete from public.subdomains where id = any (v_subs);
  delete from public.hosts where id = any (v_hosts);
  if cardinality(v_subs) + cardinality(v_hosts) > 0 then
    insert into public.audit_logs (action, metadata) values ('assets_deleted', jsonb_build_object('subdomains', cardinality(v_subs),
      'hosts', cardinality(v_hosts), 'findings', v_findings));
  end if;
  return jsonb_build_object('deleted', cardinality(v_subs) + cardinality(v_hosts) > 0, 'subdomains', cardinality(v_subs),
    'hosts', cardinality(v_hosts), 'findings', v_findings, 'kept_shared_hosts', v_shared, 'blocked', to_jsonb(v_blocked),
    'reason', case when cardinality(v_blocked) > 0 then 'Some rows hold findings reported by other people, so they were kept. An admin can delete them.' end);
end;
$$;

create or replace function public.delete_host(p_host_id uuid)
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '30s'
as $$
declare v public.hosts; v_findings integer;
begin
  perform public._require_writer();
  select * into v from public.hosts where id = p_host_id for update;
  if v.id is null then return jsonb_build_object('deleted', false, 'reason', 'This host no longer exists.'); end if;
  if not public.recon_is_admin() and exists (select 1 from public.findings where host_id = v.id and owner_id is distinct from auth.uid()) then
    return jsonb_build_object('deleted', false, 'reason', 'This host has findings reported by other people. Ask an admin to delete it.');
  end if;
  delete from public.findings where host_id = v.id;
  get diagnostics v_findings = row_count;
  delete from public.hosts where id = v.id;
  insert into public.audit_logs (action, target_id, metadata)
  values ('host_deleted', v.target_id, jsonb_build_object('ip', v.ip, 'findings', v_findings));
  return jsonb_build_object('deleted', true, 'reason', null);
end;
$$;

-- An admin must confirm when other people's work goes too; everyone else is
-- refused in that case. The counts are in the answer either way.
create or replace function public.delete_target(p_target_id uuid, p_confirm_others boolean default false)
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '120s'
as $$
declare v public.targets; v_scans integer; v_findings integer; v_reason text; v_all jsonb;
begin
  perform public._require_writer();
  select * into v from public.targets where id = p_target_id for update;
  if v.id is null then
    return jsonb_build_object('deleted', false, 'reason', 'This group no longer exists.', 'others_scans', 0, 'others_findings', 0);
  end if;
  select count(*) into v_scans from public.scans where target_id = v.id and requested_by is distinct from auth.uid();
  select count(*) into v_findings from public.findings where target_id = v.id and owner_id is distinct from auth.uid();
  v_reason := case
    when v.is_console then 'The console group cannot be deleted.'
    when v_scans + v_findings = 0 then null
    when not public.recon_is_admin() then format('This group holds %s scans and %s findings of other people. Only an admin can delete it.', v_scans, v_findings)
    when not coalesce(p_confirm_others, false) then format('This also deletes %s scans and %s findings of other people. Confirm to go on.', v_scans, v_findings)
  end;
  if v_reason is not null then
    return jsonb_build_object('deleted', false, 'reason', v_reason, 'others_scans', v_scans, 'others_findings', v_findings);
  end if;
  select jsonb_build_object('target_id', v.id, 'name', v.name, 'others_scans', v_scans, 'others_findings', v_findings,
    'scans', (select count(*) from public.scans where target_id = v.id), 'findings', (select count(*) from public.findings where target_id = v.id),
    'hosts', (select count(*) from public.hosts where target_id = v.id), 'subdomains', (select count(*) from public.subdomains where target_id = v.id),
    'scope_entries', (select count(*) from public.scope_entries where target_id = v.id)) into v_all;
  -- Findings first: everything else would clear its id on each of them.
  delete from public.findings where target_id = v.id;
  delete from public.subdomains where target_id = v.id;
  delete from public.hosts where target_id = v.id;
  -- A running scan stops at its next heartbeat, which finds no row.
  delete from public.targets where id = v.id;
  insert into public.audit_logs (action, metadata) values ('target_deleted', v_all);
  return jsonb_build_object('deleted', true, 'reason', null, 'others_scans', v_scans, 'others_findings', v_findings);
end;
$$;

revoke all on function public.delete_assets(uuid[], uuid[]), public.delete_host(uuid), public.delete_target(uuid, boolean) from public, anon;
grant execute on function public.delete_assets(uuid[], uuid[]), public.delete_host(uuid), public.delete_target(uuid, boolean) to authenticated;

notify pgrst, 'reload schema';
