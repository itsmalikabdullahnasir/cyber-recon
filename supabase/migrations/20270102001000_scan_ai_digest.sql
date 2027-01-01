-- Decouple the Gemini narrative from the scan so bulk scans never each call the LLM.
-- The scan stores a cheap redacted digest (boundary A) in ai_digest; a single paced
-- background drainer turns digests into ai_summary at a capped rate. ai_attempts stops a
-- digest that keeps failing from being retried forever. All additive and nullable.
alter table public.scans add column if not exists ai_digest jsonb;
alter table public.scans add column if not exists ai_attempts smallint not null default 0;

-- The drainer looks for done scans that have a digest but no summary yet; a partial index
-- keeps that lookup cheap even with a large scans table.
create index if not exists scans_ai_pending_idx on public.scans (finished_at)
  where status = 'done' and ai_digest is not null and ai_summary is null;
