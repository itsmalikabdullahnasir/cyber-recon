-- The scan queue: one way in, one way to claim, one way back in.
set local lock_timeout = '4s';

-- 1. Targets and the allowlist. Same answers as lib/scope.ts and worker/app/scope.py.
create or replace function public._is_public_ip(p_ip inet)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select case when family(p_ip) = 4 then not (p_ip <<= any (array['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
      '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15',
      '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3']::inet[]))
    else p_ip <<= '2000::/3'::inet and not (p_ip <<= any (array['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20']::inet[])) end;
$$;

create or replace function public._is_domain(p_name text)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select length(p_name) <= 253
    and p_name ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$';
$$;

-- The normal form of a domain or public IP, or null.
create or replace function public._clean_target(p_value text)
returns text
language plpgsql stable
set search_path = public, pg_temp
as $$
declare v text := regexp_replace(lower(btrim(p_value, E' \t\r\n')), '[.]$', '');
begin
  if public._is_domain(v) then return v; end if;
  -- 08.8.8.8 is refused: some tools read a leading zero as octal and would scan another address.
  if v ~ '^[0-9a-f.:]+$' and (v ~ ':' or v !~ '(^|[.])0[0-9]') and pg_input_is_valid(v, 'inet') and public._is_public_ip(v::inet) then
    return host(v::inet);
  end if;
  return null;
end;
$$;

-- Why an active scan of this name or address is refused; null when allowed.
-- Deny beats allow, and entries past their end date count for nothing.
create or replace function public._scope_refusal(p_target_id uuid, p_value text)
returns text
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare
  v text := regexp_replace(lower(btrim(p_value)), '[.]$', '');
  v_ip inet; v_labels text[]; v_parents text[] := '{}'; v_bad text; v_allowed boolean := false;
begin
  if not exists (select 1 from public.targets where id = p_target_id and scope = 'In Scope') then
    return 'This group is marked Out of Scope, so active scans are off. Change that on the group page first.';
  end if;
  -- A ban that cannot be read must not be skipped.
  select e.value into v_bad from public.scope_entries e
  where e.target_id = p_target_id and e.effect = 'deny' and (e.expires_at is null or e.expires_at > now())
    and case when e.kind in ('ip', 'cidr') then not pg_input_is_valid(btrim(e.value), 'inet')
             else not public._is_domain(regexp_replace(lower(btrim(e.value)), '^[*][.]|[.]$', '', 'g')) end
  limit 1;
  if v_bad is not null then
    return format('The deny entry "%s" cannot be read. Fix or remove it first.', v_bad);
  end if;

  if v ~ '^[0-9a-f.:]+$' and (v ~ ':' or v !~ '(^|[.])0[0-9]') and pg_input_is_valid(v, 'inet') then
    v_ip := v::inet;
    if exists (select 1 from public.scope_entries e
               where e.target_id = p_target_id and e.effect = 'deny' and e.kind in ('ip', 'cidr')
                 and (e.expires_at is null or e.expires_at > now())
                 and case when pg_input_is_valid(btrim(e.value), 'inet') then v_ip <<= btrim(e.value)::inet else false end) then
      return 'Denied by this group''s scope list.';
    end if;
    v_allowed := exists (select 1 from public.scope_entries e
      where e.target_id = p_target_id and e.effect = 'allow' and e.kind in ('ip', 'cidr')
        and (e.expires_at is null or e.expires_at > now())
        and case when pg_input_is_valid(btrim(e.value), 'inet') then v_ip <<= btrim(e.value)::inet else false end);
  elsif public._is_domain(v) then
    -- a.b.example.com -> b.example.com, example.com
    v_labels := string_to_array(v, '.');
    select coalesce(array_agg(array_to_string(v_labels[i:], '.')), '{}') into v_parents
    from generate_series(2, cardinality(v_labels) - 1) i;
    if exists (select 1 from public.scope_entries e
               where e.target_id = p_target_id and e.effect = 'deny' and e.kind in ('domain', 'wildcard')
                 and (e.expires_at is null or e.expires_at > now())
                 and case when e.kind = 'wildcard' or btrim(e.value) like '*.%'
                          then regexp_replace(lower(btrim(e.value)), '^[*][.]|[.]$', '', 'g') = any (v_parents)
                          else regexp_replace(lower(btrim(e.value)), '[.]$', '') = v end) then
      return 'Denied by this group''s scope list.';
    end if;
    -- Exact values only, so this stays an index lookup on a long list.
    v_allowed := exists (select 1 from public.scope_entries e
      where e.target_id = p_target_id and e.effect = 'allow' and (e.expires_at is null or e.expires_at > now())
        and ((e.kind = 'domain' and e.value = v)
          or (e.kind = 'wildcard' and e.value = any (v_parents || array(select '*.' || x from unnest(v_parents) x)))));
  end if;
  return case when v_allowed then null else 'Not on this group''s allowlist yet.' end;
end;
$$;

create or replace function public.scope_allows(p_target_id uuid, p_value text)
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select (auth.uid() is null or public.recon_is_member()) and public._scope_refusal(p_target_id, p_value) is null;
$$;

-- 2. Every scan starts here.
create or replace function public.enqueue_scans(p_target_id uuid, p_mode text, p_items text[],
  p_pipeline jsonb default null, p_profile_id uuid default null, p_priority integer default 0)
returns jsonb
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '30s'
as $$
declare
  v_free integer; v_result jsonb;
  v_pipeline jsonb := nullif(p_pipeline, 'null'::jsonb);
begin
  perform public._require_writer();
  if p_mode is null or p_mode not in ('passive', 'full') then raise exception 'Choose a passive or a full scan.'; end if;
  if coalesce(cardinality(p_items), 0) = 0 then raise exception 'Add at least one domain or IP address.'; end if;
  if cardinality(p_items) > 5000 then raise exception 'Start at most 5,000 scans at a time.'; end if;
  if p_priority is null or p_priority not between 0 and 100 then raise exception 'Priority must be between 0 and 100.'; end if;
  if not exists (select 1 from public.targets where id = p_target_id) then raise exception 'This group no longer exists.'; end if;
  if p_profile_id is not null then
    -- Without its modules the worker would run the standard sequence instead.
    select coalesce(v_pipeline, nullif(modules, '[]'::jsonb)) into v_pipeline from public.pipeline_profiles where id = p_profile_id;
    if not found then raise exception 'This scan profile no longer exists.'; end if;
  end if;
  if v_pipeline is not null and (jsonb_typeof(v_pipeline) <> 'array' or jsonb_array_length(v_pipeline) not between 1 and 100
      or exists (select 1 from jsonb_array_elements(v_pipeline) m where jsonb_typeof(m -> 'id') is distinct from 'string')) then
    raise exception 'The list of scan modules is not valid.';
  end if;

  -- One at a time, so two requests cannot queue the same target twice or pass the limit together.
  perform pg_advisory_xact_lock(hashtext('recon.enqueue'));
  select greatest(0, 10000 - count(*)) into v_free from public.scans where requested_by = auth.uid() and status = 'queued';

  with given as (
    select btrim(t.raw) raw, public._clean_target(t.raw) value, t.n from unnest(p_items) with ordinality t(raw, n)
    where nullif(btrim(t.raw), '') is not null
  ), items as (
    select distinct on (coalesce(value, raw)) raw, value, n from given order by coalesce(value, raw), n
  ), judged as materialized (
    select i.*, case when i.value is null then 'Not a valid domain or public IP address.'
                     when p_mode = 'full' then public._scope_refusal(p_target_id, i.value) end reason
    from items i
  ), checked as materialized (
    -- IN over a list is hashed whatever the planner guesses; a join here became 5,000 x 5,000.
    select j.*, j.reason is null and j.value in (select s.input from public.scans s
      where s.status in ('queued', 'running') and s.target_id = p_target_id and (s.mode = p_mode or s.mode = 'full')) waiting
    from judged j
  ), fresh as materialized (
    select c.value, c.n, gen_random_uuid() id, row_number() over (order by c.n) pos from checked c
    where c.reason is null and not c.waiting
  ), added as (
    insert into public.scans (id, target_id, input, mode, status, requested_by, requested_by_email, profile_id, pipeline, priority, created_at)
    select f.id, p_target_id, f.value, p_mode, 'queued', auth.uid(), auth.jwt() ->> 'email', p_profile_id, v_pipeline, p_priority,
           now() + f.pos * interval '1 microsecond'  -- keeps the order of the list
    from fresh f where f.pos <= v_free
    returning 1
  )
  select jsonb_build_object(
    'accepted', coalesce((select jsonb_agg(jsonb_build_object('target', f.value, 'scan_id', f.id) order by f.n)
                          from fresh f where f.pos <= v_free), '[]'::jsonb),
    'duplicate', coalesce((select jsonb_agg(c.value order by c.n) from checked c where c.waiting), '[]'::jsonb),
    'refused', coalesce((select jsonb_agg(jsonb_build_object('target', x.target, 'reason', x.reason) order by x.n) from (
        select coalesce(j.value, j.raw) target, j.reason, j.n from judged j where j.reason is not null
        union all
        select f.value, 'You already have 10,000 scans waiting. Try again when some have finished.', f.n from fresh f where f.pos > v_free
      ) x), '[]'::jsonb))
  into v_result;

  insert into public.audit_logs (action, target_id, metadata)
  values ('scans_enqueued', p_target_id, jsonb_build_object('mode', p_mode, 'accepted', jsonb_array_length(v_result -> 'accepted'),
    'duplicate', jsonb_array_length(v_result -> 'duplicate'), 'refused', jsonb_array_length(v_result -> 'refused'),
    'first', (select jsonb_agg(x -> 'target') from (select x from jsonb_array_elements(v_result -> 'accepted') x limit 20) s)));
  return v_result;
end;
$$;

revoke all on function public._is_public_ip(inet), public._is_domain(text), public._clean_target(text),
  public._scope_refusal(uuid, text) from public, anon, authenticated;
revoke all on function public.scope_allows(uuid, text), public.enqueue_scans(uuid, text, text[], jsonb, uuid, integer) from public, anon;
grant execute on function public.scope_allows(uuid, text) to authenticated, service_role;
grant execute on function public.enqueue_scans(uuid, text, text[], jsonb, uuid, integer) to authenticated;

notify pgrst, 'reload schema';
