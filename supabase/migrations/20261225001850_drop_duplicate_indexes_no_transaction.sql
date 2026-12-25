-- RUN OUTSIDE A TRANSACTION, one statement at a time (one per line), after
-- 20261225001800. Each index is a copy of another one, or its first columns are
-- the same as those of a wider one, so it only costs writes.
drop index concurrently if exists public.hosts_target_ip_idx;
drop index concurrently if exists public.hosts_target_id_idx;
drop index concurrently if exists public.subdomains_target_name_idx;
drop index concurrently if exists public.subdomains_target_id_idx;
drop index concurrently if exists public.findings_fingerprint_idx;
drop index concurrently if exists public.findings_severity_idx;
drop index concurrently if exists public.findings_host_id_idx;
drop index concurrently if exists public.findings_target_totals_idx;
drop index concurrently if exists public.scans_status_idx;
drop index concurrently if exists public.scans_owner_idx;
drop index concurrently if exists public.scans_created_at_idx;
drop index concurrently if exists public.scope_entries_target_idx;
