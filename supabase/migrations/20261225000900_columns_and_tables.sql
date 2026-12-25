-- New columns and tables. Every added column is nullable or has a constant
-- default, so no table is rewritten. Checks on existing tables are added NOT
-- VALID (no scan under the lock); 20261225001800 validates them.
set local lock_timeout = '4s';

alter table public.scans
  add column if not exists claimed_by text,
  add column if not exists lease_expires_at timestamptz,
  add column if not exists run_after timestamptz,
  add column if not exists diff jsonb,
  add column if not exists schedule_id uuid,
  add column if not exists failed_stages integer not null default 0,
  add column if not exists crash_count integer not null default 0;
alter table public.hosts
  add column if not exists ports_scanned_at timestamptz,
  add column if not exists ipv6 text[];
alter table public.subdomains
  add column if not exists cnames text[],
  add column if not exists ipv6 text[],
  add column if not exists cert jsonb,
  add column if not exists cert_not_after timestamptz;
alter table public.findings
  add column if not exists dedupe_key text,
  add column if not exists accepted_until timestamptz,
  add column if not exists accepted_reason text,
  add column if not exists suppressed_by_rule uuid,
  add column if not exists verification text not null default 'unverified',
  add column if not exists verified_at timestamptz,
  add column if not exists verification_note text,
  add column if not exists not_seen_count integer not null default 0,
  add column if not exists status_changed_at timestamptz;
alter table public.scope_entries
  add column if not exists effect text not null default 'allow',
  add column if not exists expires_at timestamptz;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'findings_verification_check') then
    alter table public.findings add constraint findings_verification_check
      check (verification in ('unverified', 'confirmed', 'not_confirmed', 'inconclusive')) not valid;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'scope_entries_effect_check') then
    alter table public.scope_entries add constraint scope_entries_effect_check
      check (effect in ('allow', 'deny')) not valid;
  end if;
  -- People may use 0 to 100. Below zero is for background work of the worker.
  if not exists (select 1 from pg_constraint where conname = 'scans_priority_range') then
    alter table public.scans add constraint scans_priority_range
      check (priority between -10 and 100) not valid;
  end if;
end
$$;
create index if not exists scope_entries_deny_idx on public.scope_entries (target_id) where effect = 'deny';

create table if not exists public.endpoints (
  id uuid primary key default gen_random_uuid(),
  target_id uuid not null references public.targets(id) on delete cascade,
  scan_id uuid references public.scans(id) on delete set null,
  host text not null,
  -- The unique index below cannot hold very long values.
  url text not null check (length(url) <= 2000),
  path text not null default '/',
  method text not null default 'GET',
  params text[],
  sources text[],
  kind text not null check (kind in ('page', 'form', 'api', 'script', 'sourcemap', 'path', 'url')),
  status integer,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  unique (target_id, method, url)
);
create index if not exists endpoints_target_host_idx on public.endpoints (target_id, host);
create index if not exists endpoints_scan_idx on public.endpoints (scan_id);

create table if not exists public.asset_events (
  id bigint generated always as identity primary key,
  target_id uuid not null references public.targets(id) on delete cascade,
  scan_id uuid references public.scans(id) on delete set null,
  kind text not null check (kind in ('subdomain_new', 'host_new', 'port_opened', 'port_closed', 'cert_new',
    'cert_changed', 'tech_changed', 'finding_new', 'finding_reopened', 'finding_not_seen')),
  asset_type text not null,
  asset_key text not null,
  before jsonb,
  after jsonb,
  severity text not null default 'Info' check (severity in ('Info', 'Low', 'Medium', 'High', 'Critical')),
  created_at timestamptz not null default now()
);
create index if not exists asset_events_target_idx on public.asset_events (target_id, created_at desc);
create index if not exists asset_events_scan_idx on public.asset_events (scan_id);

create table if not exists public.suppression_rules (
  id uuid primary key default gen_random_uuid(),
  target_id uuid not null references public.targets(id) on delete cascade,
  match jsonb not null check (jsonb_typeof(match) = 'object'),
  action text not null check (action in ('false_positive', 'accepted_risk')),
  reason text not null check (length(btrim(reason)) between 1 and 1000),
  expires_at timestamptz not null,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now(),
  hits integer not null default 0,
  last_hit_at timestamptz,
  constraint suppression_rules_max_12_months check (expires_at <= created_at + interval '366 days')
);
create index if not exists suppression_rules_target_idx on public.suppression_rules (target_id);

create table if not exists public.scan_schedules (
  id uuid primary key default gen_random_uuid(),
  target_id uuid not null references public.targets(id) on delete cascade,
  inputs text[] not null check (cardinality(inputs) between 1 and 50),
  mode text not null default 'passive' check (mode = 'passive'),
  profile_id uuid references public.pipeline_profiles(id) on delete set null,
  pipeline jsonb,
  every_hours integer not null check (every_hours between 6 and 720),
  next_run_at timestamptz not null default now(),
  last_run_at timestamptz,
  enabled boolean not null default true,
  owner_id uuid not null default auth.uid(),
  owner_email text default (auth.jwt() ->> 'email'),
  created_at timestamptz not null default now()
);
create index if not exists scan_schedules_target_idx on public.scan_schedules (target_id);
create index if not exists scan_schedules_due_idx on public.scan_schedules (next_run_at) where enabled;

create table if not exists public.metrics_daily (
  day date not null,
  target_id uuid not null references public.targets(id) on delete cascade,
  open_by_severity jsonb not null default '{}'::jsonb,
  new_findings integer not null default 0,
  fixed_findings integer not null default 0,
  live_hosts integer not null default 0,
  subdomains integer not null default 0,
  primary key (day, target_id)
);
create index if not exists metrics_daily_target_idx on public.metrics_daily (target_id, day desc);

create table if not exists public.worker_heartbeats (
  worker_id text primary key,
  at timestamptz not null default now(),
  info jsonb not null default '{}'::jsonb
);

-- Everyone on the team reads; the worker (service role) writes.
do $$
declare t text;
begin
  foreach t in array array['endpoints', 'asset_events', 'suppression_rules', 'scan_schedules', 'metrics_daily', 'worker_heartbeats'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "team read" on public.%I', t);
    execute format('create policy "team read" on public.%I for select to authenticated using ((select public.recon_is_member()))', t);
    execute format('revoke all on public.%I from public, anon, authenticated', t);
    execute format('grant select on public.%I to authenticated', t);
    execute format('grant all on public.%I to service_role', t);
  end loop;
end
$$;

-- Rules are created by create_suppression_rule(), which checks them.
drop policy if exists "creator or admin delete" on public.suppression_rules;
create policy "creator or admin delete" on public.suppression_rules for delete to authenticated
  using ((select public.recon_is_admin()) or (created_by = (select auth.uid()) and (select public.recon_can_write())));
grant delete on public.suppression_rules to authenticated;

drop policy if exists "owner insert" on public.scan_schedules;
drop policy if exists "owner update" on public.scan_schedules;
drop policy if exists "owner delete" on public.scan_schedules;
create policy "owner insert" on public.scan_schedules for insert to authenticated
  with check ((select public.recon_can_write()) and owner_id = (select auth.uid())
    and (owner_email is null or lower(owner_email) = lower((select auth.jwt()) ->> 'email')));
create policy "owner update" on public.scan_schedules for update to authenticated
  using ((select public.recon_can_write()) and ((select public.recon_is_admin()) or owner_id = (select auth.uid())))
  with check ((select public.recon_is_admin()) or (owner_id = (select auth.uid())
    and (owner_email is null or lower(owner_email) = lower((select auth.jwt()) ->> 'email'))));
create policy "owner delete" on public.scan_schedules for delete to authenticated
  using ((select public.recon_is_admin()) or owner_id = (select auth.uid()));
grant insert, update, delete on public.scan_schedules to authenticated;

notify pgrst, 'reload schema';
