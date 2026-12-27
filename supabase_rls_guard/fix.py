"""Generate review-first fix SQL. This tool never applies SQL itself."""
from __future__ import annotations

from .core import TABLE_RE, GuardError


def _q(name: str) -> str:
    if not TABLE_RE.match(name or ""):
        raise GuardError(f"Unsafe identifier: {name!r}")
    return f'"{name}"'


def fix_sql(tables, owner_column="user_id", public_tables=()) -> str:
    lines = [
        "-- Supabase RLS Guard: review-first fix SQL",
        "-- Generated locally. Nothing has been applied. Read every line,",
        "-- adjust table/column names to your schema, then run it yourself",
        "-- in the Supabase SQL editor or as a migration.",
        "-- After applying, re-run: supabase-rls-guard check",
        "",
    ]
    for table in tables:
        t = _q(table)
        if table in public_tables:
            lines += [
                f"-- {table}: declared public by design. Keep reads public, writes owner-only.",
                f"alter table public.{t} enable row level security;",
                f"revoke all on table public.{t} from anon, authenticated;",
                f"grant select on table public.{t} to anon, authenticated;",
                f"grant insert, update, delete on table public.{t} to authenticated;",
                f'drop policy if exists "public read" on public.{t};',
                f'create policy "public read" on public.{t} for select to anon, authenticated using (true);',
                f'drop policy if exists "owner write" on public.{t};',
                f'create policy "owner write" on public.{t} for all to authenticated '
                f"using (auth.uid() = {_q(owner_column)}) with check (auth.uid() = {_q(owner_column)});",
                "",
            ]
        else:
            lines += [
                f"-- {table}: exposed to the anon key. Lock it to the row owner.",
                f"alter table public.{t} enable row level security;",
                "-- Remove permissive policies first (check names in Dashboard > Authentication > Policies):",
                f"-- drop policy if exists \"Enable read access for all users\" on public.{t};",
                f"-- drop policy if exists \"allow all\" on public.{t};",
                f"revoke all on table public.{t} from anon;",
                f"grant select, insert, update, delete on table public.{t} to authenticated;",
                f'drop policy if exists "owner only" on public.{t};',
                f'create policy "owner only" on public.{t} for all to authenticated '
                f"using (auth.uid() = {_q(owner_column)}) with check (auth.uid() = {_q(owner_column)});",
                f"-- If {table} has no {_q(owner_column)} column, add one or replace the",
                "-- policy condition with your real ownership rule before running.",
                "",
            ]
    if not tables:
        lines.append("-- No exposed tables were passed in; nothing to generate.")
    return "\n".join(lines) + "\n"
