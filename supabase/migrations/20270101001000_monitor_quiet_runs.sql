-- Adaptive monitor cadence (opt-in, ENABLE_ADAPTIVE_MONITOR): track how many times in a row
-- a monitor's scan came back with nothing changed, so the worker can back a stable target off
-- up to a cap and snap straight back to the set interval when something changes. Additive;
-- the default 0 means "not backed off", matching current behaviour when the flag is off.
alter table public.scan_schedules add column if not exists quiet_runs smallint not null default 0;
