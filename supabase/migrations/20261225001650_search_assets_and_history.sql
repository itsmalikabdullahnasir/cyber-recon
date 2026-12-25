-- Reading: search, the asset table of a group, scan history and differences.
set local lock_timeout = '4s';

create or replace function public._url_encode(p_text text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select coalesce(string_agg(case when c ~ '^[A-Za-z0-9._~-]$' then c
    else upper(regexp_replace(encode(convert_to(c, 'UTF8'), 'hex'), '(..)', '%\1', 'g')) end, '' order by n), '')
  from regexp_split_to_table(p_text, '') with ordinality t(c, n);
$$;

-- "Contains" pattern: the user's own % and _ count as plain characters.
create or replace function public._contains(p_text text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select '%' || regexp_replace(btrim(p_text), '([\\%_])', '\\\1', 'g') || '%';
$$;

create or replace function public.search_all(p_query text, p_limit integer default 20)
returns table (kind text, id uuid, target_id uuid, title text, subtitle text, href text)
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
#variable_conflict use_column
declare
  v_q text := lower(btrim(coalesce(p_query, '')));
  v_like text := public._contains(p_query);
  v_limit integer := greatest(1, least(coalesce(p_limit, 20), 100));
begin
  perform public._require_member();
  if length(v_q) < 2 then return; end if;
  return query
  with hits as (
    (select 'target' kind, 1 rank, t.id, t.id target_id, t.name title, coalesce(t.domain, t.category) subtitle, '/targets/' || t.id href
     from public.targets t where t.name ilike v_like or t.domain ilike v_like order by t.name limit v_limit)
    union all
    -- The names come from the (target_id, name) index, so 70,000 rows are not read.
    (select 'subdomain', 2, s.id, s.target_id, s.name, concat_ws(' · ', s.ip, s.http_title), '/targets/' || s.target_id || '?tab=assets&q=' || public._url_encode(s.name)
     from (select x.target_id, x.name from public.subdomains x where x.name ilike v_like limit 2000) n
     join public.subdomains s on s.target_id = n.target_id and s.name = n.name
     order by (s.name = v_q) desc, (s.name like public._contains(v_q) and strpos(s.name, v_q) = 1) desc, length(s.name), s.name limit v_limit)
    union all
    (select 'host', 3, h.id, h.target_id, h.ip, concat_ws(' · ', h.hostname, h.open_ports), '/targets/' || h.target_id || '/hosts/' || h.id
     from public.hosts h where h.ip ilike v_like or h.hostname ilike v_like order by (h.ip = v_q) desc, h.risk_score desc nulls last, h.ip limit v_limit)
    union all
    (select 'finding', 4, f.id, f.target_id, f.title, concat_ws(' · ', f.severity::text, f.status::text, f.affected_url),
            '/findings?view=all&closed=1&q=' || public._url_encode(f.title)
     from public.findings f where f.title ilike v_like or f.cve_id ilike v_like or f.affected_url ilike v_like
     order by (f.status in ('Fixed', 'False Positive', 'Accepted Risk')), f.severity desc, f.last_seen_at desc nulls last limit v_limit)
    union all
    (select 'scan', 5, s.id, s.target_id, s.input, concat_ws(' · ', s.mode, s.status, to_char(s.created_at, 'YYYY-MM-DD')), '/scans/' || s.id
     from public.scans s where s.input ilike v_like order by s.created_at desc limit v_limit)
  ), ranked as (
    -- Take turns, so one kind with many matches does not push the others out.
    select x.*, row_number() over (partition by x.kind) n from hits x
  )
  select r.kind, r.id, r.target_id, r.title, r.subtitle, r.href from (
    select * from ranked order by n, rank limit v_limit) r order by r.rank, r.n;
end;
$$;

-- One line per subdomain, plus one per address that has no name. No SET clause
-- here, so the planner can look through it and never holds all the rows.
create or replace function public._target_asset_rows(p_target_id uuid, p_like text, p_status text, p_min_risk integer)
returns table (sub_id uuid, host_id uuid, name text, risk integer, created_at timestamptz, last_seen timestamptz)
language sql stable
as $$
  select s.id, h.id, s.name, coalesce(h.risk_score, 0), s.created_at, s.last_seen
  from public.subdomains s
  left join public.hosts h on h.target_id = p_target_id and h.ip = coalesce(s.ip, s.resolved_ips[1])
  where s.target_id = p_target_id and (p_status is null or s.status = p_status)
    and (p_like is null or s.name ilike p_like or s.ip ilike p_like or s.http_title ilike p_like)
    and (p_min_risk is null or coalesce(h.risk_score, 0) >= p_min_risk)
  union all
  select null, h.id, h.ip, coalesce(h.risk_score, 0), h.created_at, null
  from public.hosts h
  where h.target_id = p_target_id and (p_status is null or h.status::text = p_status or (p_status = 'Active' and h.status = 'Live'))
    and (p_like is null or h.ip ilike p_like or h.hostname ilike p_like)
    and (p_min_risk is null or coalesce(h.risk_score, 0) >= p_min_risk)
    and not exists (select 1 from public.subdomains s where s.target_id = p_target_id and coalesce(s.ip, s.resolved_ips[1]) = h.ip);
$$;

create or replace function public.get_target_assets(p_target_id uuid, p_search text default null, p_status text default null,
  p_min_risk integer default null, p_sort text default 'risk', p_page integer default 1, p_page_size integer default 50)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare
  v_like text := case when nullif(btrim(p_search), '') is not null then public._contains(p_search) end;
  v_status text := nullif(nullif(btrim(p_status), ''), 'All');
  v_risk integer := nullif(p_min_risk, 0);
  v_size integer := greatest(1, least(coalesce(p_page_size, 50), 200));
  v_page integer := greatest(1, least(coalesce(p_page, 1), 100000));
  v_total bigint; v_rows jsonb;
begin
  perform public._require_member();
  select count(*) into v_total from public._target_asset_rows(p_target_id, v_like, v_status, v_risk);
  with page as (
    select a.*, row_number() over () n from (
      select * from public._target_asset_rows(p_target_id, v_like, v_status, v_risk) r
      order by case when p_sort = 'name' then r.name end, case when p_sort = 'newest' then r.created_at end desc nulls last,
               case when p_sort = 'last_seen' then r.last_seen end desc nulls last,
               case when coalesce(p_sort, 'risk') not in ('name', 'newest', 'last_seen') then r.risk end desc nulls last, r.name, r.host_id
      limit v_size offset (v_page - 1) * v_size) a
  )
  select coalesce(jsonb_agg(coalesce(to_jsonb(s), jsonb_build_object('id', null, 'target_id', p_target_id, 'name', p.name, 'ip', p.name,
           'status', case when h.status = 'Live' then 'Active' else 'Unknown' end, 'created_at', p.created_at))
         || jsonb_build_object('host', to_jsonb(h), 'findings', f.counts) order by p.n), '[]'::jsonb)
  into v_rows
  from page p
  left join public.subdomains s on s.id = p.sub_id
  left join public.hosts h on h.id = p.host_id
  cross join lateral (
    select jsonb_build_object('critical', count(*) filter (where x.severity = 'Critical'), 'high', count(*) filter (where x.severity = 'High'),
      'medium', count(*) filter (where x.severity = 'Medium'), 'low', count(*) filter (where x.severity = 'Low'),
      'info', count(*) filter (where x.severity = 'Info')) counts
    from public.findings x
    where (x.subdomain_id = p.sub_id or (x.host_id = p.host_id and x.subdomain_id is null))
      and x.status not in ('Fixed', 'False Positive', 'Accepted Risk')) f;
  return jsonb_build_object('total', v_total, 'rows', v_rows);
end;
$$;

create or replace function public.get_scan_history(p_scan_id uuid default null)
returns table (id uuid, target_id uuid, input text, mode text, status text, stage text, stages jsonb, error text,
  requested_by_email text, created_at timestamptz, started_at timestamptz, finished_at timestamptz, retry_count integer,
  max_retries integer, priority integer, worker_heartbeat_at timestamptz, duration_seconds integer, hosts_discovered integer,
  findings_created integer, findings_updated integer, findings_resolved integer, logs jsonb)
language sql stable
set search_path = public, pg_temp
as $$
  select s.id, s.target_id, s.input, s.mode, s.status, s.stage, s.stages, s.error,
    s.requested_by_email, s.created_at, s.started_at, s.finished_at, s.retry_count,
    s.max_retries, s.priority, s.worker_heartbeat_at, s.duration_seconds,
    s.hosts_discovered, s.findings_created, s.findings_updated, s.findings_resolved,
    coalesce((select jsonb_agg(to_jsonb(l) order by l.created_at desc) from public.scan_logs l where l.scan_id = s.id), '[]'::jsonb)
  from public.scans s
  where p_scan_id is null or s.id = p_scan_id
  order by s.created_at desc limit 200;
$$;

-- What changed since the previous scan of the same input.
create or replace function public.get_scan_diff(p_scan_id uuid)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare v public.scans;
begin
  perform public._require_member();
  select * into v from public.scans where id = p_scan_id;
  if v.id is null then return null; end if;
  return jsonb_build_object(
    'baseline', coalesce((v.diff ->> 'baseline')::boolean, not exists (select 1 from public.scans p
      where p.target_id = v.target_id and p.input = v.input and p.status = 'done' and p.id <> v.id and p.created_at < v.created_at)),
    'counts', coalesce((select jsonb_object_agg(kind, n) from (select kind, count(*) n from public.asset_events where scan_id = v.id group by kind) c), '{}'::jsonb),
    'events', coalesce((select jsonb_agg(to_jsonb(e) order by e.rank desc, e.id) from (
      select a.*, a.severity::public.severity_t rank from public.asset_events a where a.scan_id = v.id order by rank desc, a.id limit 200) e), '[]'::jsonb));
end;
$$;

-- Two scans side by side: their own numbers, and every change recorded for
-- this input after the older one, up to and including the newer one.
create or replace function public.compare_scans(p_a uuid, p_b uuid)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare a public.scans; b public.scans; v_ids uuid[];
begin
  perform public._require_member();
  select * into a from public.scans where id = p_a;
  select * into b from public.scans where id = p_b;
  if a.id is null or b.id is null then return null; end if;
  if a.created_at > b.created_at then select * into a from public.scans where id = p_b; select * into b from public.scans where id = p_a; end if;
  if a.target_id = b.target_id and a.input = b.input then
    select coalesce(array_agg(id), '{}') into v_ids from public.scans
    where target_id = a.target_id and input = a.input and created_at > a.created_at and created_at <= b.created_at;
  end if;
  return jsonb_build_object('comparable', v_ids is not null,
    'a', to_jsonb(a) - 'stages' - 'pipeline', 'b', to_jsonb(b) - 'stages' - 'pipeline',
    'counts', coalesce((select jsonb_object_agg(kind, n) from (select kind, count(*) n from public.asset_events where scan_id = any (v_ids) group by kind) c), '{}'::jsonb),
    'events', coalesce((select jsonb_agg(to_jsonb(e) order by e.id) from (
      select * from public.asset_events where scan_id = any (v_ids) order by id desc limit 200) e), '[]'::jsonb));
end;
$$;

revoke all on function public._url_encode(text), public._contains(text), public._target_asset_rows(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.search_all(text, integer), public.get_target_assets(uuid, text, text, integer, text, integer, integer),
  public.get_scan_history(uuid), public.get_scan_diff(uuid), public.compare_scans(uuid, uuid) from public, anon;
grant execute on function public.search_all(text, integer), public.get_target_assets(uuid, text, text, integer, text, integer, integer),
  public.get_scan_history(uuid), public.get_scan_diff(uuid), public.compare_scans(uuid, uuid) to authenticated, service_role;

notify pgrst, 'reload schema';
