create table public.todos (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users,
  title text not null
);
alter table public.todos enable row level security;
create policy "own todos" on public.todos for all using (auth.uid() = owner);
