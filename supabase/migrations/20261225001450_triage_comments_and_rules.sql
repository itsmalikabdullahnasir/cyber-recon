-- Triage, comments and suppression rules. Any team member except a viewer may
-- triage any finding.
set local lock_timeout = '4s';

drop function if exists public.update_findings_group(text, text, text, text, text);
drop function if exists public.update_findings_groups(text[], text, text, text, text);
drop function if exists public.update_findings_groups(text[], text, text, text, text, text, timestamptz);
drop function if exists public.set_finding_sla(text, timestamptz);

create or replace function public.update_findings_groups(p_group_ids text[], p_status text default null,
  p_priority text default null, p_notes text default null, p_assigned_to text default null,
  p_accepted_reason text default null, p_accepted_until timestamptz default null, p_target_ids uuid[] default null)
returns integer
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare updated_count integer;
begin
  perform public._require_writer();
  if coalesce(cardinality(p_group_ids), 0) = 0 then return 0; end if;
  if cardinality(p_group_ids) > 200 then raise exception 'Update at most 200 findings at a time'; end if;
  if p_status is not null and p_status not in ('New', 'Confirmed', 'Reported', 'Fixed', 'False Positive', 'Accepted Risk') then
    raise exception 'Invalid finding status';
  end if;
  if p_priority is not null and p_priority not in ('None', 'Low', 'Medium', 'High', 'Critical') then
    raise exception 'Invalid finding priority';
  end if;
  if p_status = 'Accepted Risk' and nullif(btrim(coalesce(p_accepted_reason, p_notes)), '') is null then
    raise exception 'Say why this risk is accepted.';
  end if;
  if p_accepted_until is not null and (p_accepted_until <= now() or p_accepted_until > now() + interval '366 days') then
    raise exception 'Accept a risk until a date within the next 12 months.';
  end if;

  -- A trigger clears the acceptance when the status moves to something else.
  update public.findings f
  set status = coalesce(p_status::public.finding_status_t, f.status),
      finding_priority = coalesce(p_priority, f.finding_priority),
      finding_notes = case when p_notes is null then f.finding_notes else nullif(btrim(p_notes), '') end,
      assigned_to = case when p_assigned_to is null then f.assigned_to else nullif(btrim(p_assigned_to), '') end,
      accepted_reason = case when coalesce(p_status, f.status::text) <> 'Accepted Risk' then null
        else coalesce(nullif(btrim(p_accepted_reason), ''), case when p_status is not null then nullif(btrim(p_notes), '') end, f.accepted_reason) end,
      accepted_until = case when coalesce(p_status, f.status::text) <> 'Accepted Risk' then null
        when p_status is not null then coalesce(p_accepted_until, now() + interval '90 days')
        else coalesce(p_accepted_until, f.accepted_until) end
  -- Without a host the group id can be the same in two targets.
  where public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = any (p_group_ids)
    and (p_target_ids is null or f.target_id = any (p_target_ids));
  get diagnostics updated_count = row_count;

  if updated_count > 0 then
    insert into public.audit_logs (action, metadata)
    values ('update_findings', jsonb_strip_nulls(jsonb_build_object('findings', cardinality(p_group_ids), 'status', p_status,
      'priority', p_priority, 'assigned_to', p_assigned_to, 'notes_changed', case when p_notes is not null then true end,
      'accepted_reason', p_accepted_reason, 'accepted_until', p_accepted_until)));
  end if;
  return updated_count;
end;
$$;

create or replace function public.update_findings_group(p_group_id text, p_status text default null,
  p_priority text default null, p_notes text default null, p_assigned_to text default null,
  p_accepted_reason text default null, p_accepted_until timestamptz default null)
returns integer
language sql
set search_path = public, pg_temp
as $$
  select public.update_findings_groups(array[p_group_id], p_status, p_priority, p_notes, p_assigned_to, p_accepted_reason, p_accepted_until);
$$;

create or replace function public.set_finding_sla(p_group_id text, p_due_at timestamptz, p_target_id uuid default null)
returns integer
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare updated_count integer;
begin
  perform public._require_writer();
  update public.findings f set sla_due_at = p_due_at
  where public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = p_group_id
    and (p_target_id is null or f.target_id = p_target_id);
  get diagnostics updated_count = row_count;
  if updated_count > 0 then
    insert into public.audit_logs (action, metadata)
    values ('set_finding_sla', jsonb_build_object('group_id', p_group_id, 'due_at', p_due_at, 'updated', updated_count));
  end if;
  return updated_count;
end;
$$;

create or replace function public.add_finding_comment(p_finding_id uuid, p_body text)
returns uuid
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare comment_id uuid;
begin
  perform public._require_writer();
  if nullif(btrim(p_body), '') is null or length(btrim(p_body)) > 5000 then
    raise exception 'Comment must contain 1 to 5000 characters';
  end if;
  if not exists (select 1 from public.findings where id = p_finding_id) then
    raise exception 'This finding no longer exists. Reload the page.';
  end if;
  insert into public.finding_comments (finding_id, body) values (p_finding_id, btrim(p_body)) returning id into comment_id;
  insert into public.audit_logs (action, metadata)
  values ('add_finding_comment', jsonb_build_object('finding_id', p_finding_id, 'comment_id', comment_id));
  return comment_id;
end;
$$;

create or replace function public.get_finding_comments(p_group_id text default null)
returns jsonb
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(jsonb_agg(to_jsonb(c) order by c.created_at desc), '[]'::jsonb)
  from public.findings f join public.finding_comments c on c.finding_id = f.id
  where p_group_id is not null and public.recon_is_member()
    and public.finding_group_id(f.cve_id, f.title, f.host_id, f.affected_url) = p_group_id;
$$;

-- Suppression rules -----------------------------------------------------------
create or replace function public._check_suppression(p_match jsonb)
returns void
language plpgsql stable
set search_path = public, pg_temp
as $$
begin
  if jsonb_typeof(p_match) is distinct from 'object'
     or exists (select 1 from jsonb_each(p_match) e where e.key not in ('source', 'title_contains', 'host_pattern', 'severity_max')
                  or jsonb_typeof(e.value) not in ('string', 'null')) then
    raise exception 'A rule can match on source, title_contains, host_pattern and severity_max.';
  end if;
  -- Severity alone would hide whole classes of findings.
  if nullif(btrim(p_match ->> 'source'), '') is null and length(coalesce(btrim(p_match ->> 'title_contains'), '')) < 3
     and length(regexp_replace(coalesce(p_match ->> 'host_pattern', ''), '[*.\s]', '', 'g')) < 3 then
    raise exception 'This rule is too broad. Name a source, part of the title (3 letters or more) or a host.';
  end if;
  if p_match ->> 'severity_max' not in ('Info', 'Low', 'Medium', 'High', 'Critical') then
    raise exception 'Unknown severity in the rule.';
  end if;
end;
$$;

-- The open findings a rule covers: what the preview counts is what the rule changes.
create or replace function public._suppression_hits(p_target_id uuid, p_match jsonb)
returns setof uuid
language sql stable
set search_path = public, pg_temp
as $$
  select f.id from public.findings f
  where f.target_id = p_target_id and f.status = 'New'
    and (p_match ->> 'source' is null or f.source = p_match ->> 'source')
    and public._suppression_matches(p_match, f.source, f.title,
      case when p_match ->> 'host_pattern' is not null then public._finding_host(f.affected_url, f.subdomain_id, f.host_id) end, f.severity);
$$;

create or replace function public.preview_suppression(p_target_id uuid, p_match jsonb)
returns integer
language plpgsql stable security definer
set search_path = public, pg_temp
set statement_timeout = '20s'
as $$
begin
  perform public._require_member();
  perform public._check_suppression(p_match);
  return (select count(*) from public._suppression_hits(p_target_id, p_match));
end;
$$;

-- Applies to what is New today and to everything found until the rule ends.
create or replace function public.create_suppression_rule(p_target_id uuid, p_match jsonb, p_action text, p_reason text, p_expires_at timestamptz)
returns uuid
language plpgsql security definer
set search_path = public, pg_temp
set statement_timeout = '60s'
as $$
declare v_id uuid; v_hits integer;
begin
  perform public._require_writer();
  perform public._check_suppression(p_match);
  if p_action is null or p_action not in ('false_positive', 'accepted_risk') then raise exception 'Choose false positive or accepted risk.'; end if;
  if nullif(btrim(p_reason), '') is null then raise exception 'Say why these findings can be ignored.'; end if;
  if p_expires_at is null or p_expires_at <= now() or p_expires_at > now() + interval '366 days' then
    raise exception 'Choose an end date within the next 12 months.';
  end if;
  insert into public.suppression_rules (target_id, match, action, reason, expires_at, created_by)
  values (p_target_id, p_match, p_action, btrim(p_reason), p_expires_at, auth.uid()) returning id into v_id;
  update public.findings f
  set status = case p_action when 'false_positive' then 'False Positive' else 'Accepted Risk' end::public.finding_status_t,
      suppressed_by_rule = v_id,
      accepted_until = case when p_action = 'accepted_risk' then p_expires_at end,
      accepted_reason = case when p_action = 'accepted_risk' then btrim(p_reason) end
  where f.id in (select public._suppression_hits(p_target_id, p_match)) and f.status = 'New';
  get diagnostics v_hits = row_count;
  if v_hits > 0 then update public.suppression_rules set hits = v_hits, last_hit_at = now() where id = v_id; end if;
  insert into public.audit_logs (action, target_id, metadata)
  values ('suppression_rule_created', p_target_id, jsonb_build_object('rule_id', v_id, 'match', p_match, 'rule_action', p_action,
    'reason', btrim(p_reason), 'expires_at', p_expires_at, 'findings', v_hits));
  return v_id;
end;
$$;

-- Deleting a rule is the undo: what it hid is open again, unless a person has
-- decided on the finding since.
create or replace function public._undo_suppression_rule()
returns trigger
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare v_count integer;
begin
  update public.findings set status = 'New', suppressed_by_rule = null where suppressed_by_rule = old.id;
  get diagnostics v_count = row_count;
  insert into public.audit_logs (action, target_id, metadata)
  select 'suppression_rule_deleted', t.id, jsonb_build_object('rule_id', old.id, 'match', old.match, 'reopened', v_count)
  from public.targets t where t.id = old.target_id;
  return null;
end;
$$;
create or replace trigger suppression_rules_undo after delete on public.suppression_rules
  for each row execute function public._undo_suppression_rule();

revoke all on function public._check_suppression(jsonb), public._suppression_hits(uuid, jsonb), public._undo_suppression_rule() from public, anon, authenticated;
revoke all on function public.update_findings_groups(text[], text, text, text, text, text, timestamptz, uuid[]),
  public.update_findings_group(text, text, text, text, text, text, timestamptz), public.set_finding_sla(text, timestamptz, uuid),
  public.add_finding_comment(uuid, text), public.get_finding_comments(text), public.preview_suppression(uuid, jsonb),
  public.create_suppression_rule(uuid, jsonb, text, text, timestamptz), public.finding_group_id(text, text, uuid, text) from public, anon;
grant execute on function public.update_findings_groups(text[], text, text, text, text, text, timestamptz, uuid[]),
  public.update_findings_group(text, text, text, text, text, text, timestamptz), public.set_finding_sla(text, timestamptz, uuid),
  public.add_finding_comment(uuid, text), public.get_finding_comments(text), public.preview_suppression(uuid, jsonb),
  public.create_suppression_rule(uuid, jsonb, text, text, timestamptz), public.finding_group_id(text, text, uuid, text) to authenticated, service_role;

notify pgrst, 'reload schema';
