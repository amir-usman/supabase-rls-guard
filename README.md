# Supabase RLS Guard 🛡️

**Before you launch, check whether anyone can read your database.**

AI builders (Lovable, Bolt, Cursor…) create the app fast — but Supabase
tables are often left with Row Level Security off, or with a permissive
`using (true)` policy. Your public anon key ships in the browser by
design, so if RLS is wrong, anyone who opens your site can read whole
tables. In one scan of 1,645 Lovable-built apps, 170 (10.3%) had
critical RLS flaws (CVE-2025-48757).

Supabase RLS Guard is a plug-and-play, zero-dependency launch check for
**your own** project: enter your details once, get a launch score, see
exactly which tables the public key can read (row counts only — never
row data), and get ready-to-review owner-only fix SQL.

## Quick start

```bash
git clone https://github.com/amir-usman/supabase-rls-guard
cd supabase-rls-guard

# 1. Setup wizard: project URL, table names (or scan your app code),
#    public-by-design tables, owner column, ownership confirmation.
python3 bin/supabase_rls_guard.py setup --code-dir ../my-app

# 2. Your public anon/publishable key goes in an environment variable,
#    never in the config file. (Dashboard > Project Settings > API)
export SUPABASE_ANON_KEY='<your anon or publishable key>'

# 3. Verify, then check.
python3 bin/supabase_rls_guard.py doctor
python3 bin/supabase_rls_guard.py check
```

Example output:

```
Launch score: 60/100  (3 table(s) checked, discovery: openapi_unavailable_for_anon)
[CRITICAL] orders: exposed  rows visible: 42
           Anyone with the public anon key can read 42 row(s).
[INFO    ] blog_posts: public_by_design  rows visible: 7
[INFO    ] notes: protected_no_grant
```

## Fix what it finds

```bash
python3 bin/supabase_rls_guard.py fix-sql --out fix.sql
```

This generates review-first SQL per exposed table: enable RLS, revoke
anon access, drop permissive policies, and an owner-only policy
(`auth.uid() = user_id`, column confirmed in setup). **The tool never
applies SQL** — you read it, adjust it to your schema, and run it
yourself in the Supabase SQL editor or as a migration. Then re-run
`check` to confirm the score.

## CI gate and AI agents

```bash
python3 bin/supabase_rls_guard.py check --json   # agent/CI-readable report
echo $?   # 0 = clean, 1 = exposed table found, 3 = stopped early
```

Drop it into CI before deploy (see `examples/github-actions.yml`) so a
new open table fails the build instead of reaching users. The JSON
report carries per-table status, severity, visible row count and the
next step — see `CONNECTOR.md` for the agent contract.

## Safety rules (built in, not optional)

- **Your project only.** Setup requires an explicit ownership
  confirmation; the config refuses to run without it.
- **Public key only.** `service_role`, secret and authenticated keys are
  detected and rejected before any request is sent. The key is read
  from an environment variable and never printed or stored.
- **Read-only, count-only probes.** Each probe is
  `GET /rest/v1/<table>?select=*&limit=0` with `Prefer: count=exact` —
  a row count comes back, never rows. No insert/update/delete probe
  exists in this tool.
- **Hard stops.** HTTP 429 or an invalid-key answer stops the scan
  instead of guessing. Probes are spaced out (default 0.25s).
- **SQL is generated, never applied.**

## How table discovery works

Newer Supabase projects no longer list tables to the anon key, so the
guard combines three sources: the PostgREST OpenAPI root when it
answers, the table list from your setup, and table names found in your
own app code (`.from('todos')`) via `--code-dir`.

## What makes this different (honest comparison)

This is not the first RLS checker, and it does not try to be a full
security audit. Supabase's own Security Advisor and dedicated tools
already exist — here is where each fits:

| Option | What it does well | Gap this tool fills |
|---|---|---|
| [Supabase Security Advisor](https://seedq.dev/learn/supabase-security-advisor-warnings) (built-in linter) | Flags RLS-off tables and permissive policies inside the dashboard | Dashboard-only; no outside-in anon probe, no launch score, no CI gate |
| [supabase-rls-check](https://pypi.org/project/supabase-rls-check/) | Deep catalog audit (16+ patterns), MCP server, GitHub Action | Needs a SQL catalog export step; heavier setup for a first launch check |
| Hosted vibe-app scanners ([AppSafe](https://www.appsafe.dev/), [LatchDog comparison](https://latchdog.com/guides/vibe-coding-security-scanners-compared)) | Broad checks (headers, leaked keys, open DB), monitoring | Paid plans for full findings/monitoring; your key and results go to a third party |
| **Supabase RLS Guard** | — | Free, local, zero dependencies; setup wizard; tables discovered from your own code; count-only probe; launch score; owner-only fix SQL with your confirmed column; CI exit codes + agent JSON |

For a deep audit, use the Advisor and a catalog tool as well. For
"can a stranger read my tables right now, and what SQL fixes it?" —
that is this tool, in one command.

Background reading:
[RLS misconfiguration crisis in vibe-coded apps](https://korsolutions.net/posts/the-vibe-coding-security-crisis/) ·
[what `rls_disabled_in_public` means](https://latchdog.com/guides/supabase-rls-disabled-in-public) ·
[permission denied 42501 explained](https://tomodahinata.com/en/blog/supabase-permission-denied-42501-fix-guide)

## Limitations (read these)

- The anon probe shows only what an unauthenticated visitor can read.
  It does **not** audit authenticated-user policies (user A reading
  user B's rows), storage buckets, Edge Functions, or
  `SECURITY DEFINER` functions.
- A table with zero rows visible may still be open but empty — the
  report says so instead of claiming a pass.
- Tables not discovered (not in config, code, or OpenAPI) are not
  checked. A clean report is a launch check, not a guarantee.
- Only scan projects you own or are authorised to test.

## Install as a package

```bash
pip install .          # or: pipx install .
supabase-rls-guard --version
```

Python 3.10+, standard library only, zero dependencies. MIT licensed.
Not affiliated with Supabase.
