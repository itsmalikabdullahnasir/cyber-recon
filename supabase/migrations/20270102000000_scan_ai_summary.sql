-- Optional Gemini executive summary for a scan (ENABLE_GEMINI, boundary A). Written by the
-- worker from a redacted digest; null when Gemini is off or gave nothing. Additive and
-- nullable, so nothing changes when the feature is off.
alter table public.scans add column if not exists ai_summary text;
