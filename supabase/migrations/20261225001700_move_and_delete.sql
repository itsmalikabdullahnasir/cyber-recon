-- Moving and deleting results, each in one transaction: it happens completely
-- or not at all. Hosts are looked up here from the subdomain's addresses. A host
-- that a subdomain outside the selection still uses stays where it is.
set local lock_timeout = '4s';

-- The selected subdomains and hosts, with the hosts behind the subdomains.
create or replace function public._resolve_assets(p_subs uuid[], p_hosts uuid[])
returns table (host_id uuid, shared boolean)
language sql stable
set search_path = public, pg_temp
as $$
  with subs as materialized (
    select s.target_id, i.ip from public.subdomains s cross join lateral unnest(array_append(s.resolved_ips, s.ip)) i(ip)
    where s.id = any (p_subs) and i.ip is not null
  ), picked as materialized (
    select h.id, h.target_id, h.ip from public.hosts h where h.id = any (p_hosts)
    union select h.id, h.target_id, h.ip from subs s join public.hosts h on h.target_id = s.target_id and h.ip = s.ip
  ), others as materialized (
    select distinct s.target_id, i.ip from public.subdomains s cross join lateral unnest(array_append(s.resolved_ips, s.ip)) i(ip)
    where s.target_id in (select p.target_id from picked p) and s.id <> all (coalesce(p_subs, '{}'))
      and i.ip in (select p.ip from picked p)
  )
  select p.id, exists (select 1 from others o where o.target_id = p.target_id and o.ip = p.ip) from picked p;
$$;

-- Give one finding its new group, host and subdomain. When the group already
-- has the same finding, the two become one: the one with triage on it stays.
create or replace function public._relocate_finding(p_id uuid, p_to uuid, p_host uuid, p_sub uuid)
returns boolean
language plpgsql
set search_path = public, pg_temp
as $$
declare f public.findings; t public.findings; v_print text; v_keep uuid; v_drop uuid;
begin
  select * into f from public.findings where id = p_id for update;
  v_print := case when f.dedupe_key is not null then public._finding_fingerprint(p_to, f.dedupe_key)
    -- The formula of the worker before dedupe_key, so it still recognises the row.
    else encode(sha256(convert_to(p_to::text, 'UTF8') || '\x00'::bytea || convert_to(coalesce(p_host::text, ''), 'UTF8') || '\x00'::bytea
      || convert_to(coalesce(f.affected_url, ''), 'UTF8') || '\x00'::bytea || convert_to(coalesce(f.cve_id, ''), 'UTF8') || '\x00'::bytea
      || convert_to(f.title, 'UTF8')), 'hex') end;
  select * into t from public.findings x
  where x.id <> f.id and x.target_id = p_to and (x.fingerprint = v_print
    or (public.finding_group_id(x.cve_id, x.title, x.host_id, x.affected_url) = public.finding_group_id(f.cve_id, f.title, p_host, f.affected_url)
        and x.title = f.title and (x.dedupe_key is null or f.dedupe_key is null)))
  limit 1 for update;
  if t.id is null then
    update public.findings set target_id = p_to, host_id = p_host, subdomain_id = p_sub, fingerprint = v_print where id = f.id;
    return false;
  end if;
  v_keep := case when t.status = 'New' and t.finding_notes is null and t.assigned_to is null
                  and (f.status <> 'New' or f.finding_notes is not null or f.assigned_to is not null) then f.id else t.id end;
  v_drop := case when v_keep = f.id then t.id else f.id end;
  update public.finding_comments set finding_id = v_keep where finding_id = v_drop;
  delete from public.findings where id = v_drop;
  update public.findings set target_id = p_to, host_id = p_host, subdomain_id = p_sub,
    dedupe_key = coalesce(f.dedupe_key, t.dedupe_key),
    fingerprint = case when f.dedupe_key is not null then v_print else coalesce(t.fingerprint, v_print) end,
    occurrence_count = f.occurrence_count + t.occurrence_count,
    first_seen_at = least(coalesce(f.first_seen_at, f.created_at), coalesce(t.first_seen_at, t.created_at)),
    last_seen_at = greatest(f.last_seen_at, t.last_seen_at)
  where id = v_keep;
  return true;
end;
$$;

create or replace function public._move_assets(p_subs uuid[], p_hosts uuid[], p_to uuid)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_subs uuid[]; h record; s record; f record; v_dest uuid;
  v_hosts jsonb := '{}'; v_submap jsonb := '{}';  -- old id -> id in the new group
  v_moved uuid[] := '{}'; v_drop_hosts uuid[] := '{}'; v_drop_subs uuid[] := '{}';
  v_copied integer := 0; v_findings integer := 0; v_merged integer := 0;
begin
  select coalesce(array_agg(id), '{}') into v_subs from public.subdomains where id = any (p_subs) and target_id <> p_to;

  for h in select x.*, r.shared from public._resolve_assets(v_subs, p_hosts) r join public.hosts x on x.id = r.host_id
           where x.target_id <> p_to order by x.id loop
    select id into v_dest from public.hosts where target_id = p_to and ip = h.ip;
    if h.shared then
      -- Still used in the old group: the new group gets its own copy.
      if v_dest is null then
        insert into public.hosts select (jsonb_populate_record(x, jsonb_build_object('id', gen_random_uuid(), 'target_id', p_to))).*
        from public.hosts x where x.id = h.id returning id into v_dest;
        v_copied := v_copied + 1;
      end if;
    else
      v_moved := v_moved || h.id;
      if v_dest is null then
        update public.hosts set target_id = p_to where id = h.id;
        v_dest := h.id;
      else
        update public.hosts d set hostname = coalesce(d.hostname, h.hostname), open_ports = coalesce(d.open_ports, h.open_ports),
          services = coalesce(d.services, h.services), ports = coalesce(d.ports, h.ports), os_guess = coalesce(d.os_guess, h.os_guess),
          tech = coalesce(d.tech, h.tech), notes = coalesce(d.notes, h.notes), risk_score = greatest(d.risk_score, h.risk_score)
        where d.id = v_dest;
        v_drop_hosts := v_drop_hosts || h.id;
      end if;
      update public.host_history set host_id = v_dest, target_id = p_to where host_id = h.id;
      update public.activities set host_id = v_dest, target_id = p_to where host_id = h.id;
    end if;
    v_hosts := v_hosts || jsonb_build_object(h.id::text, v_dest);
  end loop;

  for s in select * from public.subdomains where id = any (v_subs) order by id loop
    select id into v_dest from public.subdomains where target_id = p_to and name = s.name;
    if v_dest is null then
      update public.subdomains set target_id = p_to where id = s.id;
      v_dest := s.id;
    else
      update public.subdomains d set ip = coalesce(d.ip, s.ip), resolved_ips = coalesce(d.resolved_ips, s.resolved_ips), url = coalesce(d.url, s.url),
        http_status = coalesce(d.http_status, s.http_status), http_title = coalesce(d.http_title, s.http_title), tech = coalesce(d.tech, s.tech),
        last_seen = greatest(d.last_seen, s.last_seen)
      where d.id = v_dest;
      v_drop_subs := v_drop_subs || s.id;
    end if;
    v_submap := v_submap || jsonb_build_object(s.id::text, v_dest);
    delete from public.endpoints e where e.target_id = s.target_id and e.host = s.name
      and exists (select 1 from public.endpoints d where d.target_id = p_to and d.method = e.method and d.url = e.url);
    update public.endpoints set target_id = p_to where target_id = s.target_id and host = s.name;
  end loop;

  for f in select id, host_id, subdomain_id from public.findings
           where target_id <> p_to and (subdomain_id = any (v_subs) or host_id = any (v_moved)) order by id loop
    if public._relocate_finding(f.id, p_to, (v_hosts ->> f.host_id::text)::uuid, (v_submap ->> f.subdomain_id::text)::uuid) then
      v_merged := v_merged + 1;
    end if;
    v_findings := v_findings + 1;
  end loop;
  update public.web_screenshots w set target_id = p_to, subdomain_id = (v_submap ->> w.subdomain_id::text)::uuid where w.subdomain_id = any (v_subs);
  delete from public.subdomains where id = any (v_drop_subs);
  delete from public.hosts where id = any (v_drop_hosts);
  return jsonb_build_object('subdomains', cardinality(v_subs), 'hosts', cardinality(v_moved), 'copied_hosts', v_copied,
    'merged_assets', cardinality(v_drop_subs) + cardinality(v_drop_hosts), 'findings', v_findings, 'merged_findings', v_merged);
end;
$$;

create or replace function public.move_assets(p_subdomain_ids uuid[], p_host_ids uuid[], p_to uuid)
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare v jsonb;
begin
  perform public._require_writer();
  if coalesce(cardinality(p_subdomain_ids), 0) + coalesce(cardinality(p_host_ids), 0) > 1000 then
    raise exception 'Move at most 1,000 rows at a time.';
  end if;
  if not exists (select 1 from public.targets where id = p_to) then raise exception 'The group to move to no longer exists.'; end if;
  v := public._move_assets(p_subdomain_ids, p_host_ids, p_to) || jsonb_build_object('moved', true);
  insert into public.audit_logs (action, target_id, metadata) values ('assets_moved', p_to, v);
  return v;
end;
$$;

-- Refuses, and names them, when the other group already has one of the scan's
-- addresses or names: the person decides, nothing is merged silently.
create or replace function public.move_scan_to_group(p_scan_id uuid, p_to uuid)
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare v public.scans; v_subs uuid[]; v_hosts uuid[]; v_conflicts text[]; v_from uuid; v_id uuid;
begin
  perform public._require_writer();
  select * into v from public.scans where id = p_scan_id for update;
  if v.id is null then return jsonb_build_object('moved', false, 'conflicts', '[]'::jsonb, 'reason', 'This scan no longer exists.'); end if;
  if not (public.recon_is_admin() or v.requested_by = auth.uid()) then
    return jsonb_build_object('moved', false, 'conflicts', '[]'::jsonb, 'reason', 'Only the person who started this scan or an admin can move it.');
  end if;
  if v.status = 'running' then
    return jsonb_build_object('moved', false, 'conflicts', '[]'::jsonb, 'reason', 'This scan is running. Wait until it has finished, or stop it.');
  end if;
  if not exists (select 1 from public.targets where id = p_to) then raise exception 'The group to move to no longer exists.'; end if;
  v_from := v.target_id;
  if v_from = p_to then return jsonb_build_object('moved', true, 'conflicts', '[]'::jsonb); end if;

  select coalesce(array_agg(id), '{}') into v_subs from public.subdomains where scan_id = v.id and target_id = v_from;
  select coalesce(array_agg(id), '{}') into v_hosts from public.hosts where scan_id = v.id and target_id = v_from;
  select coalesce(array_agg(x order by x), '{}') into v_conflicts from (
    select d.name x from public.subdomains s join public.subdomains d on d.target_id = p_to and d.name = s.name where s.id = any (v_subs)
    union
    select d.ip from public._resolve_assets(v_subs, v_hosts) r join public.hosts h on h.id = r.host_id
      join public.hosts d on d.target_id = p_to and d.ip = h.ip
    limit 100) c;
  if cardinality(v_conflicts) > 0 then
    return jsonb_build_object('moved', false, 'conflicts', to_jsonb(v_conflicts),
      'reason', 'The other group already has these. Move them one by one in the results table, where they are merged.');
  end if;

  perform public._move_assets(v_subs, v_hosts, p_to);
  -- Findings about neither a host nor a subdomain follow the scan itself.
  for v_id in select id from public.findings where scan_id = v.id and target_id = v_from and host_id is null and subdomain_id is null loop
    perform public._relocate_finding(v_id, p_to, null, null);
  end loop;
  update public.asset_events set target_id = p_to where scan_id = v.id;
  update public.web_screenshots set target_id = p_to where scan_id = v.id and target_id = v_from and subdomain_id is null;
  update public.scans set target_id = p_to where id = v.id;
  insert into public.audit_logs (action, target_id, metadata)
  values ('scan_moved', p_to, jsonb_build_object('scan_id', v.id, 'input', v.input, 'from', v_from));
  return jsonb_build_object('moved', true, 'conflicts', '[]'::jsonb);
end;
$$;

revoke all on function public._resolve_assets(uuid[], uuid[]), public._relocate_finding(uuid, uuid, uuid, uuid),
  public._move_assets(uuid[], uuid[], uuid) from public, anon, authenticated;
revoke all on function public.move_assets(uuid[], uuid[], uuid), public.move_scan_to_group(uuid, uuid) from public, anon;
grant execute on function public.move_assets(uuid[], uuid[], uuid), public.move_scan_to_group(uuid, uuid) to authenticated;

notify pgrst, 'reload schema';
