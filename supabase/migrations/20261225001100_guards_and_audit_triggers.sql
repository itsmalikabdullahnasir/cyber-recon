-- Rules a policy cannot express (it does not see old and new values together),
-- and audit entries nobody has to remember to write.
-- A direct API request runs as the role authenticated. The checked functions
-- run as their owner, and the worker as service_role, so they are not stopped.
set local lock_timeout = '4s';

-- 1. Name and time on audit entries and comments come from the session.
create or replace function public._stamp_author()
returns trigger
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is null then
    return new;  -- the worker
  end if;
  if tg_table_name = 'audit_logs' then
    new.actor_id := auth.uid();
    new.actor_email := auth.jwt() ->> 'email';
  else
    new.author_id := auth.uid();
    new.author_email := auth.jwt() ->> 'email';
  end if;
  new.created_at := now();
  return new;
end;
$$;
create or replace trigger audit_logs_stamp before insert on public.audit_logs
  for each row execute function public._stamp_author();
create or replace trigger finding_comments_stamp before insert on public.finding_comments
  for each row execute function public._stamp_author();

-- 2. Every change of the allowlist, one entry per statement and group.
create or replace function public._audit_scope_entries()
returns trigger
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  -- A deleted group takes its list with it; delete_target() records that.
  if tg_op = 'INSERT' then
    insert into public.audit_logs (action, target_id, metadata)
    select 'scope_added', n.target_id, jsonb_build_object('count', count(*), 'entries',
      jsonb_agg(jsonb_build_object('kind', n.kind, 'value', n.value, 'effect', n.effect, 'expires_at', n.expires_at)))
    from new_rows n join public.targets t on t.id = n.target_id group by n.target_id;
  elsif tg_op = 'DELETE' then
    insert into public.audit_logs (action, target_id, metadata)
    select 'scope_removed', o.target_id, jsonb_build_object('count', count(*), 'entries',
      jsonb_agg(jsonb_build_object('kind', o.kind, 'value', o.value, 'effect', o.effect)))
    from old_rows o join public.targets t on t.id = o.target_id group by o.target_id;
  else
    insert into public.audit_logs (action, target_id, metadata)
    select 'scope_changed', n.target_id, jsonb_build_object('count', count(*), 'entries',
      jsonb_agg(jsonb_build_object('from', to_jsonb(o) - 'id' - 'created_at' - 'created_by', 'to', to_jsonb(n) - 'id' - 'created_at' - 'created_by')))
    from new_rows n join old_rows o on o.id = n.id join public.targets t on t.id = n.target_id
    where to_jsonb(o) is distinct from to_jsonb(n) group by n.target_id;
  end if;
  return null;
end;
$$;
create or replace trigger scope_entries_audit_insert after insert on public.scope_entries
  referencing new table as new_rows for each statement execute function public._audit_scope_entries();
create or replace trigger scope_entries_audit_update after update on public.scope_entries
  referencing old table as old_rows new table as new_rows for each statement execute function public._audit_scope_entries();
create or replace trigger scope_entries_audit_delete after delete on public.scope_entries
  referencing old table as old_rows for each statement execute function public._audit_scope_entries();

create or replace function public._audit_target_scope()
returns trigger
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  insert into public.audit_logs (action, target_id, metadata)
  values ('target_scope_changed', new.id, jsonb_build_object('name', new.name, 'from', old.scope, 'to', new.scope));
  return null;
end;
$$;
create or replace trigger targets_audit_scope after update of scope on public.targets
  for each row when (old.scope is distinct from new.scope) execute function public._audit_target_scope();

-- 3. Groups: the console group stays, and nobody deletes a colleague's work.
create or replace function public._guard_targets()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if current_user not in ('authenticated', 'anon') then
    return case when tg_op = 'DELETE' then old else new end;
  end if;
  if tg_op = 'UPDATE' then
    raise exception 'The console group cannot be switched to another group.' using errcode = '42501';
  end if;
  if old.is_console then
    raise exception 'The console group cannot be deleted.' using errcode = '42501';
  end if;
  if not public.recon_is_admin() and (
       exists (select 1 from public.scans where target_id = old.id and requested_by is distinct from auth.uid())
       or exists (select 1 from public.findings where target_id = old.id and owner_id is distinct from auth.uid())) then
    raise exception 'This group holds scans or findings of other people. Ask an admin to delete it.' using errcode = '42501';
  end if;
  return old;
end;
$$;
create or replace trigger targets_guard_console before update of is_console on public.targets
  for each row when (old.is_console is distinct from new.is_console) execute function public._guard_targets();
create or replace trigger targets_guard_delete before delete on public.targets
  for each row execute function public._guard_targets();

-- 4. Scans: the queue rules also hold for hand-made requests.
create or replace function public._guard_scans()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if new.status = 'failed' and old.status <> 'failed' and new.finished_at is null then
    new.finished_at := now();  -- "Stop" from the browser does not send it
  end if;
  if current_user not in ('authenticated', 'anon') or public.recon_is_admin() then
    return new;
  end if;
  if (new.retry_count, new.max_retries, new.requested_by, new.requested_by_email, new.input, new.mode, new.pipeline,
      new.profile_id, new.claimed_by, new.lease_expires_at, new.crash_count, new.schedule_id)
     is distinct from
     (old.retry_count, old.max_retries, old.requested_by, old.requested_by_email, old.input, old.mode, old.pipeline,
      old.profile_id, old.claimed_by, old.lease_expires_at, old.crash_count, old.schedule_id) then
    raise exception 'These scan settings cannot be changed. Start a new scan instead.' using errcode = '42501';
  end if;
  if old.status = 'running' and new.status = 'queued' then
    raise exception 'This scan is running. Stop it first.' using errcode = '42501';
  end if;
  if new.priority is distinct from old.priority and new.priority not between 0 and 100 then
    raise exception 'Priority must be between 0 and 100.';
  end if;
  return new;
end;
$$;
create or replace trigger scans_guard before update on public.scans
  for each row execute function public._guard_scans();

-- 5. Findings: keep the reporter, date status changes, and drop what belonged
--    to the old status (an acceptance, a suppression).
create or replace function public._findings_before_update()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if new.owner_id is distinct from old.owner_id and current_user in ('authenticated', 'anon') then
    raise exception 'The reporter of a finding cannot be changed.' using errcode = '42501';
  end if;
  if new.status is distinct from old.status then
    new.status_changed_at := now();
    if new.status::text <> 'Accepted Risk' then
      new.accepted_until := null;
      new.accepted_reason := null;
    elsif new.accepted_until is null then
      new.accepted_until := now() + interval '90 days';  -- nothing is accepted forever
    end if;
    if new.suppressed_by_rule is not distinct from old.suppressed_by_rule then
      new.suppressed_by_rule := null;
    end if;
  end if;
  return new;
end;
$$;
create or replace trigger findings_before_update before update on public.findings
  for each row when (old.status is distinct from new.status or old.owner_id is distinct from new.owner_id)
  execute function public._findings_before_update();

revoke all on function public._stamp_author(), public._audit_scope_entries(), public._audit_target_scope(),
  public._guard_targets(), public._guard_scans(), public._findings_before_update() from public, anon, authenticated;
