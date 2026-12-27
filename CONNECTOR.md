# Supabase RLS Guard — Muse / AI-agent connector guide

Use this tool to answer one question for the project owner: **can an
unauthenticated visitor read tables in my own Supabase project with the
public anon key, and what SQL fixes it?**

## Rules for agents
- Only run against a project the user owns and has confirmed
  (`i_own_this_project: true` in config, set by the setup wizard).
- The anon/publishable key comes from the environment variable named in
  the config. Never ask the user to paste a service_role/secret key,
  never print any key, never write a key into a file.
- Probes are read-only and count-only by design. Do not add write
  probes, do not fetch rows to "prove" exposure.
- Fix SQL is generated for human review. Never apply it yourself;
  the user runs it in their SQL editor/migration after reading it.
- On exit code 3 (stopped early: 429 or invalid key), report and stop;
  do not retry in a loop.

## Commands
```bash
python3 bin/supabase_rls_guard.py setup --code-dir <app>   # wizard
python3 bin/supabase_rls_guard.py doctor                   # config + key check
python3 bin/supabase_rls_guard.py check --json             # report (below)
python3 bin/supabase_rls_guard.py fix-sql --out fix.sql    # review-first SQL
python3 bin/supabase_rls_guard.py discover --code-dir <app>
```

## Report contract (`check --json`)
- `launch_score` 0-100, `exposed_tables` list, `discovery` source,
  `stopped_early` (null or reason), `next_step` sentence.
- Per table: `status` one of `exposed`, `public_by_design`,
  `no_rows_visible`, `protected_no_grant`, `not_found`, `inconclusive`;
  `severity` critical/high/medium/low/info; `visible_rows` count or null.
- Exit codes: 0 clean, 1 exposed table found, 2 usage/config error,
  3 stopped early.

## Honest limits to repeat to the user
Anon probe only: authenticated policies, storage, functions and
undiscovered tables are not covered. Zero visible rows can mean an
empty open table. A clean report is a launch check, not a full audit.
