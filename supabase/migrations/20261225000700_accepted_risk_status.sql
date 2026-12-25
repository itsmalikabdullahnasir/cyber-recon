-- A new enum value cannot be used in the transaction that adds it, so it has
-- its own file and must be applied before the files after it.
alter type public.finding_status_t add value if not exists 'Accepted Risk';
