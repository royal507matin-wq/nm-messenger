-- Run the whole script in Supabase Dashboard > SQL Editor > New query.
create extension if not exists pgcrypto;
create table if not exists public.rooms (
  id uuid primary key default gen_random_uuid(),
  room_code text not null unique check (length(room_code)=8),
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.room_members (
  room_id uuid not null references public.rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key(room_id,user_id), unique(user_id)
);
create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  body text not null default '',
  kind text not null default 'text' check(kind in ('text','heart')),
  created_at timestamptz not null default now(),
  check(char_length(body)<=2000)
);
create table if not exists public.memories (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  body text not null check(char_length(body) between 1 and 500),
  created_at timestamptz not null default now()
);
create index if not exists messages_room_created_idx on public.messages(room_id,created_at);
create index if not exists memories_room_created_idx on public.memories(room_id,created_at desc);
create or replace function public.is_room_member(target_room uuid)
returns boolean language sql stable security definer set search_path=public
as $$ select exists(select 1 from public.room_members where room_id=target_room and user_id=auth.uid()); $$;
revoke all on function public.is_room_member(uuid) from public;
grant execute on function public.is_room_member(uuid) to authenticated;
alter table public.rooms enable row level security;
alter table public.room_members enable row level security;
alter table public.messages enable row level security;
alter table public.memories enable row level security;
drop policy if exists "rooms readable for joining" on public.rooms;
create policy "rooms readable for joining" on public.rooms for select to authenticated using (true);
drop policy if exists "authenticated can create room" on public.rooms;
create policy "authenticated can create room" on public.rooms for insert to authenticated with check(created_by=auth.uid());
drop policy if exists "members can view memberships" on public.room_members;
create policy "members can view memberships" on public.room_members for select to authenticated using(public.is_room_member(room_id) or user_id=auth.uid());
drop policy if exists "users can join room" on public.room_members;
create policy "users can join room" on public.room_members for insert to authenticated with check(user_id=auth.uid() and (select count(*) from public.room_members m where m.room_id=room_id)<2);
drop policy if exists "members can read messages" on public.messages;
create policy "members can read messages" on public.messages for select to authenticated using(public.is_room_member(room_id));
drop policy if exists "members can send messages" on public.messages;
create policy "members can send messages" on public.messages for insert to authenticated with check(public.is_room_member(room_id) and user_id=auth.uid());
drop policy if exists "members can read memories" on public.memories;
create policy "members can read memories" on public.memories for select to authenticated using(public.is_room_member(room_id));
drop policy if exists "members can add memories" on public.memories;
create policy "members can add memories" on public.memories for insert to authenticated with check(public.is_room_member(room_id) and user_id=auth.uid());
-- Enable realtime for chat messages (safe to run if already added).
do $$ begin alter publication supabase_realtime add table public.messages; exception when duplicate_object then null; when undefined_object then null; end $$;
do $$ begin alter publication supabase_realtime add table public.memories; exception when duplicate_object then null; when undefined_object then null; end $$;
-- Replace the broad room lookup policy with member-only access.
drop policy if exists "rooms readable for joining" on public.rooms;
create policy "members can read their room" on public.rooms for select to authenticated using(public.is_room_member(id));
-- Only the creator may add the first membership directly after creating a room.
drop policy if exists "users can join room" on public.room_members;
create policy "room creator adds first member" on public.room_members for insert to authenticated
with check(user_id=auth.uid() and exists(select 1 from public.rooms r where r.id=room_id and r.created_by=auth.uid()));
-- The second member joins through this RPC, which does not expose room codes via table reads.
create or replace function public.join_room_by_code(p_code text)
returns uuid language plpgsql security definer set search_path=public
as $$
declare target public.rooms; member_count integer;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;
  select * into target from public.rooms where room_code=upper(trim(p_code)) for update;
  if not found then return null; end if;
  if exists(select 1 from public.room_members where user_id=auth.uid()) then raise exception 'This account already belongs to a room'; end if;
  select count(*) into member_count from public.room_members where room_id=target.id;
  if member_count>=2 then return null; end if;
  insert into public.room_members(room_id,user_id) values(target.id,auth.uid());
  return target.id;
end; $$;
revoke all on function public.join_room_by_code(text) from public;
grant execute on function public.join_room_by_code(text) to authenticated;
