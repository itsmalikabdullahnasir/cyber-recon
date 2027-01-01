-- Rank discovered endpoints by how worth-a-look they are (0-100), so the admin/auth/
-- config/API surface floats to the top of the flood the page-finders turn up and static
-- noise sinks. The worker computes the score (app/endpoints_rank.py); the UI orders by it.
-- Additive and backfilled to 0; existing rows get a real score on their next scan.
alter table public.endpoints add column if not exists interest smallint not null default 0;

-- Support "most interesting first" for both the target view (by target) and a scan's
-- results dropdown (by scan).
create index if not exists endpoints_target_interest_idx on public.endpoints (target_id, interest desc);
create index if not exists endpoints_scan_interest_idx on public.endpoints (scan_id, interest desc);
