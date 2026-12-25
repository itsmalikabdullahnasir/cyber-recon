-- Saving scan results: one finding per (target, dedupe_key), whatever the title,
-- the IP address or the date in it says today. Rows from before dedupe_key
-- existed are recognised by what they describe and get the key when seen again,
-- so there is no backfill of the whole table.
set local lock_timeout = '4s';

-- Where a finding sits: host, port when unusual, and path. Scheme, query and
-- the last slash change between scans without it being another place.
create or replace function public.finding_locus(p_url text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select regexp_replace(lower(split_part(u, '/', 1)), '^([^:]+|\[.*\]):(80|443)$', '\1') || rtrim(substr(u, length(split_part(u, '/', 1)) + 1), '/')
  from (select regexp_replace(regexp_replace(btrim(coalesce(p_url, '')), '^[A-Za-z][A-Za-z0-9+.-]*://', ''), '[?#].*$', '') u) x;
$$;

-- Old titles carry changing text: a KEV prefix, a count of days, the name an
-- address was found through, a version at the end of a CVE title.
create or replace function public._finding_title_key(p_title text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select lower(btrim(regexp_replace(regexp_replace(regexp_replace(coalesce(p_title, ''),
    '^[^[:alnum:]]*KEV\s+', ''), '\s*\((\d+|via [^)]*)\)', '', 'g'), '^(CVE-\d+-\d+:.*\S)\s+v?\d\S*$', '\1')));
$$;

-- The testssl check behind a TLS finding, from the evidence or the title.
create or replace function public._tls_check(p_title text, p_evidence text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select coalesce(substring(left(p_evidence, 200) from '^testssl\.sh ([^:\s]+):'), substring(p_title from '^TLS ([A-Za-z0-9_-]+): '));
$$;

create or replace function public._finding_fingerprint(p_target uuid, p_key text)
returns text
language sql immutable parallel safe
set search_path = public, pg_temp
as $$
  select encode(sha256(convert_to(jsonb_build_array('v2', p_target::text, p_key)::text, 'UTF8')), 'hex');
$$;

-- The host name (or IP address) a finding is about.
create or replace function public._finding_host(p_url text, p_subdomain uuid, p_host uuid)
returns text
language sql stable
set search_path = public, pg_temp
as $$
  select coalesce(nullif(btrim(substring(public.finding_locus(p_url) from '^(\[[^]]*\]|[^:/]*)'), '[]'), ''),
    (select lower(name) from public.subdomains where id = p_subdomain), (select ip from public.hosts where id = p_host), '');
$$;

-- The row from before dedupe_key existed that describes the same issue.
-- p_loose also accepts the same CVE at the same place under another title.
create or replace function public._find_unkeyed(r public.findings, p_loose boolean)
returns uuid
language plpgsql stable
set search_path = public, pg_temp
as $$
declare
  v_locus text := public.finding_locus(r.affected_url);
  v_title text := public._finding_title_key(r.title);
  v_tls text := case when r.source = 'testssl' then coalesce(public._tls_check(r.title, r.evidence), split_part(r.dedupe_key, '|', 3)) end;
begin
  return (
    select f.id from public.findings f
    where f.target_id = r.target_id and f.dedupe_key is null
      and (f.host_id = r.host_id or f.subdomain_id = r.subdomain_id
           or (v_locus <> '' and md5(public.finding_locus(f.affected_url)) = md5(v_locus)))
      and case when p_loose then f.cve_id = r.cve_id
               else (coalesce(f.cve_id, '') = coalesce(r.cve_id, '') and public._finding_title_key(f.title) = v_title)
                 or (v_tls <> '' and f.source = 'testssl' and public._tls_check(f.title, f.evidence) = v_tls) end
      and (f.source = r.source or f.title = r.title or f.source is null or r.source is null)
      -- The same place: the same URL, or no URL on one side and the same server.
      and case when v_locus <> '' and coalesce(f.affected_url, '') <> '' then public.finding_locus(f.affected_url) = v_locus
               else coalesce(f.subdomain_id = r.subdomain_id, f.host_id = r.host_id, false) end
    order by (f.title = r.title) desc, (f.host_id is not distinct from r.host_id) desc, (f.status <> 'New') desc, f.last_seen_at desc nulls last, f.id
    limit 1);
end;
$$;

create or replace function public._suppression_matches(p_match jsonb, p_source text, p_title text, p_host text, p_severity public.severity_t)
returns boolean
language sql stable parallel safe
set search_path = public, pg_temp
as $$
  select (p_match ->> 'source' is null or p_source = p_match ->> 'source')
    and (p_match ->> 'title_contains' is null or strpos(lower(p_title), lower(p_match ->> 'title_contains')) > 0)
    and (p_match ->> 'severity_max' is null or p_severity <= (p_match ->> 'severity_max')::public.severity_t)
    and (p_match ->> 'host_pattern' is null
      or lower(p_host) like replace(regexp_replace(lower(p_match ->> 'host_pattern'), '([\\%_])', '\\\1', 'g'), '*', '%'));
$$;

-- p_rows: findings columns plus dedupe_key, which the worker writes as source|host|key. One result per input row, in order.
create or replace function public.upsert_findings(p_rows jsonb)
returns table (id uuid, dedupe_key text, outcome text, severity text)
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
#variable_conflict use_column
declare
  v_row jsonb; v_n bigint; r public.findings; f public.findings; v_rule public.suppression_rules;
  v_ids uuid[]; v_outcomes text[]; v_severities text[]; v_keys text[];
  v_loose boolean; v_id uuid; v_target uuid; v_open boolean;
begin
  if jsonb_typeof(p_rows) is distinct from 'array' then raise exception 'p_rows must be a JSON array'; end if;
  if jsonb_array_length(p_rows) > 1000 then raise exception 'Save at most 1,000 findings per call'; end if;
  -- One writer per target at a time: two scans can never both insert the same finding.
  for v_target in select distinct (x ->> 'target_id')::uuid from jsonb_array_elements(p_rows) x order by 1 loop
    perform pg_advisory_xact_lock(hashtext('recon.findings'), hashtext(v_target::text));
  end loop;

  -- Exact matches for all rows first, so a loose match cannot take a row that belongs to a later one.
  foreach v_loose in array array[false, true] loop
    for v_row, v_n in select x, n from jsonb_array_elements(p_rows) with ordinality t(x, n) loop
      continue when v_ids[v_n] is not null;
      r := jsonb_populate_record(null::public.findings, v_row);
      r.dedupe_key := coalesce(nullif(btrim(r.dedupe_key), ''), concat_ws('|', coalesce(r.source, ''), public._finding_host(r.affected_url, r.subdomain_id, r.host_id),
        coalesce(nullif(r.cve_id, ''), public._finding_title_key(r.title))));
      r.fingerprint := public._finding_fingerprint(r.target_id, r.dedupe_key);
      -- Someone may have deleted these while the scan was running.
      select h.id into r.host_id from (select 1) one left join public.hosts h on h.id = r.host_id;
      select s.id into r.subdomain_id from (select 1) one left join public.subdomains s on s.id = r.subdomain_id;
      select s.id into r.scan_id from (select 1) one left join public.scans s on s.id = r.scan_id;

      select x.id into v_id from public.findings x where x.fingerprint = r.fingerprint;
      if v_id is null and (not v_loose or coalesce(r.cve_id, '') <> '') then
        v_id := public._find_unkeyed(r, v_loose);
      end if;
      continue when v_id is null and not v_loose;
      v_keys[v_n] := r.dedupe_key;

      if v_id is not null then
        select * into f from public.findings x where x.id = v_id for update;
      end if;
      if v_id is not null and f.id is not null then
        v_open := f.status = 'Fixed' or (f.status = 'Accepted Risk' and f.accepted_until < now());
        update public.findings x set
          dedupe_key = r.dedupe_key, fingerprint = r.fingerprint,
          status = case when v_open then 'New' else x.status end,
          title = coalesce(r.title, x.title), severity = coalesce(r.severity, x.severity), type = coalesce(r.type, x.type),
          -- Keeping the old value when nothing changed saves writing the long texts again.
          evidence = case when r.evidence is null or r.evidence = x.evidence then x.evidence else r.evidence end,
          remediation = case when r.remediation is null or r.remediation = x.remediation then x.remediation else r.remediation end,
          cvss = coalesce(r.cvss, x.cvss), cwe = coalesce(r.cwe, x.cwe), cve_id = coalesce(r.cve_id, x.cve_id),
          tags = coalesce(r.tags, x.tags), source = coalesce(r.source, x.source),
          affected_url = coalesce(r.affected_url, x.affected_url), host_id = coalesce(r.host_id, x.host_id),
          subdomain_id = coalesce(r.subdomain_id, x.subdomain_id), scan_id = coalesce(r.scan_id, x.scan_id),
          -- A new match is "unverified"; that must not wipe an earlier check.
          verification = case when coalesce(r.verification, 'unverified') = 'unverified' then x.verification else r.verification end,
          occurrence_count = x.occurrence_count + case when x.scan_id is not distinct from r.scan_id then 0 else 1 end,
          last_seen_at = now(), first_seen_at = coalesce(x.first_seen_at, x.created_at), not_seen_count = 0
        where x.id = f.id;
        v_ids[v_n] := f.id;
        v_outcomes[v_n] := case when v_open then 'reopened' else 'seen' end;
        v_severities[v_n] := coalesce(r.severity, f.severity)::text;
        continue;
      end if;

      r.severity := coalesce(r.severity, 'Info');
      r.status := 'New';
      select * into v_rule from public.suppression_rules s
      where s.target_id = r.target_id and s.expires_at > now()
        and public._suppression_matches(s.match, r.source, r.title, public._finding_host(r.affected_url, r.subdomain_id, r.host_id), r.severity)
      order by s.created_at limit 1;
      if v_rule.id is not null then
        r.status := case v_rule.action when 'false_positive' then 'False Positive' else 'Accepted Risk' end;
        update public.suppression_rules s set hits = s.hits + 1, last_hit_at = now() where s.id = v_rule.id;
      end if;
      insert into public.findings as x (target_id, host_id, subdomain_id, scan_id, owner_id, title, type, severity, status, evidence,
        remediation, found_by, cvss, cwe, cve_id, affected_url, tags, source, finding_priority, dedupe_key, fingerprint, verification,
        first_seen_at, last_seen_at, occurrence_count, suppressed_by_rule, accepted_until, accepted_reason)
      values (r.target_id, r.host_id, r.subdomain_id, r.scan_id, r.owner_id, r.title, r.type, r.severity, r.status, r.evidence,
        r.remediation, r.found_by, r.cvss, r.cwe, r.cve_id, r.affected_url, r.tags, r.source, r.finding_priority, r.dedupe_key, r.fingerprint,
        coalesce(r.verification, 'unverified'), now(), now(), 1, v_rule.id,
        case when v_rule.action = 'accepted_risk' then v_rule.expires_at end, case when v_rule.action = 'accepted_risk' then v_rule.reason end)
      returning x.id into v_id;
      v_ids[v_n] := v_id;
      v_outcomes[v_n] := 'new';
      v_severities[v_n] := r.severity::text;
    end loop;
  end loop;

  return query select v_ids[i], v_keys[i], v_outcomes[i], v_severities[i] from generate_series(1, jsonb_array_length(p_rows)) i;
end;
$$;

revoke all on function public.finding_locus(text), public._finding_title_key(text), public._tls_check(text, text),
  public._finding_fingerprint(uuid, text), public._finding_host(text, uuid, uuid), public._find_unkeyed(public.findings, boolean),
  public._suppression_matches(jsonb, text, text, text, public.severity_t), public.upsert_findings(jsonb) from public, anon, authenticated;
-- The worker inserts findings itself until it is updated, and so do people: an index uses finding_locus().
grant execute on function public.finding_locus(text) to authenticated, service_role;
grant execute on function public.upsert_findings(jsonb) to service_role;
