
create extension if not exists pgcrypto;

create table public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 full_name text,
 role text not null default 'customer'
 check (role in ('customer','rider','admin')),
 created_at timestamptz default now()
);

create table public.orders (
 id uuid primary key default gen_random_uuid(),
 customer_id uuid references public.profiles(id),
 rider_id uuid references public.profiles(id),
 service text not null,
 pickup_address text,
 destination text not null,
 details text,
 payment_method text,
 delivery_fee numeric default 35,
 customer_lat double precision,
 customer_lng double precision,
 rider_lat double precision,
 rider_lng double precision,
 status text default 'pending',
 created_at timestamptz default now()
);

create table public.rider_applications (
 id uuid primary key default gen_random_uuid(),
 user_id uuid references public.profiles(id),
 full_name text,
 phone text,
 vehicle text,
 license_number text,
 status text default 'pending',
 created_at timestamptz default now()
);

create table public.messages (
 id uuid primary key default gen_random_uuid(),
 order_id uuid references public.orders(id) on delete cascade,
 sender_id uuid references public.profiles(id),
 body text not null,
 created_at timestamptz default now()
);

create table public.rider_locations (
 rider_id uuid primary key references public.profiles(id),
 latitude double precision,
 longitude double precision,
 updated_at timestamptz default now()
);

-- Automatically create customer profile after registration
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
 insert into public.profiles(id,full_name,role)
 values (
  new.id,
  coalesce(new.raw_user_meta_data->>'full_name',''),
  'customer'
 );
 return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Enable security
alter table public.profiles enable row level security;
alter table public.orders enable row level security;
alter table public.rider_applications enable row level security;
alter table public.messages enable row level security;
alter table public.rider_locations enable row level security;

-- Profiles
create policy "Read own profile"
on public.profiles for select to authenticated
using (id=auth.uid() or exists(
 select 1 from public.profiles p
 where p.id=auth.uid() and p.role='admin'
));

create policy "Update own profile"
on public.profiles for update to authenticated
using (id=auth.uid() or exists(
 select 1 from public.profiles p
 where p.id=auth.uid() and p.role='admin'
))
with check (id=auth.uid() or exists(
 select 1 from public.profiles p
 where p.id=auth.uid() and p.role='admin'
));

-- Orders
create policy "Customer creates orders"
on public.orders for insert to authenticated
with check (customer_id=auth.uid());

create policy "Participants read orders"
on public.orders for select to authenticated
using (
 customer_id=auth.uid()
 or rider_id=auth.uid()
 or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin')
 or (status='pending' and exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='rider'))
);

create policy "Authorized order updates"
on public.orders for update to authenticated
using (
 customer_id=auth.uid()
 or rider_id=auth.uid()
 or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin')
 or (status='pending' and exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='rider'))
)
with check (
 customer_id=auth.uid()
 or rider_id=auth.uid()
 or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin')
);

-- Rider applications
create policy "Submit own application"
on public.rider_applications for insert to authenticated
with check (user_id=auth.uid());

create policy "Read applications"
on public.rider_applications for select to authenticated
using (
 user_id=auth.uid()
 or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin')
);

create policy "Admin manages applications"
on public.rider_applications for update to authenticated
using (exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin'))
with check (exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin'));

-- Chat
create policy "Order participants read chat"
on public.messages for select to authenticated
using (
 exists(select 1 from public.orders o
 where o.id=order_id and
 (o.customer_id=auth.uid() or o.rider_id=auth.uid()
 or exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin')))
);

create policy "Order participants send chat"
on public.messages for insert to authenticated
with check (
 sender_id=auth.uid() and exists(
  select 1 from public.orders o
  where o.id=order_id and
  (o.customer_id=auth.uid() or o.rider_id=auth.uid())
 )
);

-- Rider locations
create policy "Read rider locations"
on public.rider_locations for select to authenticated
using (true);

create policy "Rider updates own location"
on public.rider_locations for insert to authenticated
with check (rider_id=auth.uid());

create policy "Rider updates location"
on public.rider_locations for update to authenticated
using (rider_id=auth.uid())
with check (rider_id=auth.uid());

-- Enable realtime
alter publication supabase_realtime add table public.orders;
alter publication supabase_realtime add table public.messages;
alter publication supabase_realtime add table public.rider_locations;
