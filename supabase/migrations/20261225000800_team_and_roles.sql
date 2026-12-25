-- Who is on the team, and what each person may do.
-- Until now every signed-in account had full access, so one switch in the Auth
-- settings was the only thing between a stranger and the data.
set local lock_timeout = '4s';

create table if not exists public.team_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  added_by uuid,
  added_at timestamptz not null default now()
);
create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin', 'analyst', 'operator', 'viewer')),
  granted_by uuid,
  granted_at timestamptz not null default now()
);
alter table public.team_members enable row level security;
alter table public.user_roles enable row level security;

-- Everyone who has an account today keeps access. Only an empty table is
-- filled, so running this again never lets a later sign-up in.
insert into public.team_members (user_id, email)
select u.id, u.email from auth.users u
where not exists (select 1 from public.team_members);

create or replace function public.recon_is_member()
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select exists (select 1 from public.team_members where user_id = auth.uid());
$$;

-- Null for somebody who is not on the team; no row in user_roles means analyst.
create or replace function public.recon_role()
returns text
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(r.role, 'analyst')
  from public.team_members m left join public.user_roles r on r.user_id = m.user_id
  where m.user_id = auth.uid();
$$;

create or replace function public.recon_is_admin()
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(public.recon_role() = 'admin', false);
$$;

create or replace function public.recon_can_write()
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(public.recon_role() <> 'viewer', false);
$$;

create or replace function public._require_member()
returns void
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is null then
    raise exception 'Sign in first.' using errcode = '42501';
  elsif not public.recon_is_member() then
    raise exception 'Your account is not on the team yet. Ask an admin to add you.' using errcode = '42501';
  end if;
end;
$$;

create or replace function public._require_writer()
returns void
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
begin
  perform public._require_member();
  if not public.recon_can_write() then
    raise exception 'Your role can look but not change anything. Ask an admin for the analyst role.' using errcode = '42501';
  end if;
end;
$$;

-- Everyone with an account, for the Team page. Role 'none' is an account that
-- is not on the team; giving it a role adds it.
create or replace function public.get_members()
returns table (user_id uuid, email text, role text, is_me boolean, last_sign_in_at timestamptz)
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
begin
  perform public._require_member();
  return query
    select u.id, u.email::text,
           case when m.user_id is null then 'none' else coalesce(r.role, 'analyst') end,
           u.id = auth.uid(), u.last_sign_in_at
    from auth.users u
    left join public.team_members m on m.user_id = u.id
    left join public.user_roles r on r.user_id = u.id
    order by u.email;
end;
$$;

create or replace function public.set_user_role(p_user uuid, p_role text)
returns boolean
language plpgsql security definer
set search_path = public, pg_temp
as $$
begin
  perform public._require_member();
  if not public.recon_is_admin() then
    raise exception 'Only an admin can change roles.' using errcode = '42501';
  end if;
  if p_role is null or p_role not in ('admin', 'analyst', 'operator', 'viewer') then
    raise exception 'Choose admin, analyst, operator or viewer.';
  end if;
  if not exists (select 1 from auth.users where id = p_user) then
    return false;
  end if;
  -- Two admins demoting each other at the same moment must not leave none.
  lock table public.user_roles in share row exclusive mode;
  if p_role <> 'admin'
     and exists (select 1 from public.user_roles where user_id = p_user and role = 'admin')
     and not exists (select 1 from public.user_roles where user_id <> p_user and role = 'admin') then
    raise exception 'This is the last admin. Make somebody else admin first.';
  end if;
  insert into public.team_members (user_id, email, added_by)
  select id, email, auth.uid() from auth.users where id = p_user
  on conflict (user_id) do nothing;
  insert into public.user_roles (user_id, role, granted_by, granted_at)
  values (p_user, p_role, auth.uid(), now())
  on conflict (user_id) do update
    set role = excluded.role, granted_by = excluded.granted_by, granted_at = excluded.granted_at;
  insert into public.audit_logs (action, metadata)
  values ('role_changed', jsonb_build_object('user_id', p_user, 'role', p_role));
  return true;
end;
$$;

-- The assignee list, from real accounts and not from text a browser sent.
create or replace function public.get_team_members()
returns table (email text, display_name text)
language sql stable security definer
set search_path = public, pg_temp
as $$
  select u.email::text, split_part(u.email, '@', 1)
  from public.team_members m join auth.users u on u.id = m.user_id
  where public.recon_is_member() and u.email is not null
  order by u.email;
$$;

drop policy if exists "team read members" on public.team_members;
create policy "team read members" on public.team_members
  for select to authenticated using ((select public.recon_is_member()));
drop policy if exists "team read roles" on public.user_roles;
create policy "team read roles" on public.user_roles
  for select to authenticated using ((select public.recon_is_member()));

revoke all on public.team_members, public.user_roles from public, anon, authenticated;
grant select on public.team_members, public.user_roles to authenticated;
grant all on public.team_members, public.user_roles to service_role;

revoke all on function public.recon_is_member(), public.recon_role(), public.recon_is_admin(),
  public.recon_can_write(), public._require_member(), public._require_writer(), public.get_members(),
  public.set_user_role(uuid, text), public.get_team_members() from public, anon;
grant execute on function public.recon_is_member(), public.recon_role(), public.recon_is_admin(),
  public.recon_can_write(), public.get_members(), public.set_user_role(uuid, text),
  public.get_team_members() to authenticated, service_role;
revoke all on function public._require_member(), public._require_writer() from authenticated;

notify pgrst, 'reload schema';
