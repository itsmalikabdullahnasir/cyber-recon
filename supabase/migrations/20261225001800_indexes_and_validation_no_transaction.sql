-- RUN OUTSIDE A TRANSACTION, one statement at a time (one per line).
-- CONCURRENTLY does not block the worker, but reads the whole table, so expect
-- up to a minute each on the findings table. If one stops half-way, drop the
-- invalid index it leaves behind and run the line again.
create index concurrently if not exists findings_unkeyed_place_idx on public.findings (target_id, md5(public.finding_locus(affected_url))) where dedupe_key is null;
create index concurrently if not exists findings_stats_idx on public.findings (target_id, status, severity, source, verification) include (tags);
create index concurrently if not exists findings_suppressed_idx on public.findings (suppressed_by_rule) where suppressed_by_rule is not null;
create index concurrently if not exists scans_target_input_idx on public.scans (target_id, input, created_at desc);
create index concurrently if not exists scans_finished_idx on public.scans (finished_at desc) where finished_at is not null;
alter table public.findings validate constraint findings_verification_check;
alter table public.scope_entries validate constraint scope_entries_effect_check;
alter table public.scans validate constraint scans_priority_range;
