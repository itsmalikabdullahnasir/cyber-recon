-- Run by itself after 20261225001900: checks existing rows without blocking writes.
alter table public.findings validate constraint findings_host_id_fkey;
