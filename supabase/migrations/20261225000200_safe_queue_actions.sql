-- Bulk queue actions used by the dashboard. Each takes p_preview => true, which
-- only counts, so the UI can show the exact number before asking to confirm.
drop function if exists public.cancel_queued_scans();
drop function if exists public.retry_failed_scans();
drop function if exists public.clear_old_scans(integer);

create or replace function public.cancel_queued_scans(p_preview boolean default false)
returns integer language plpgsql security invoker set search_path = public
as $$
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
$$;

-- Only genuine failures from the last 7 days that still have retries left.
-- Never restarts scans the user cancelled, or a backlog of old active scans.
create or replace function public.retry_failed_scans(p_preview boolean default false)
returns integer language plpgsql security invoker set search_path = public
as $$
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
$$;

-- Deletes scan records and their logs. Hosts and findings are kept (scan_id becomes null).
create or replace function public.clear_old_scans(p_days integer default 7, p_preview boolean default false)
returns integer language plpgsql security invoker set search_path = public
as $$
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
$$;

revoke execute on function public.cancel_queued_scans(boolean) from public, anon;
revoke execute on function public.retry_failed_scans(boolean) from public, anon;
revoke execute on function public.clear_old_scans(integer, boolean) from public, anon;
grant execute on function public.cancel_queued_scans(boolean) to authenticated;
grant execute on function public.retry_failed_scans(boolean) to authenticated;
grant execute on function public.clear_old_scans(integer, boolean) to authenticated;
