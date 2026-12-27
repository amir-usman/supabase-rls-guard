# Examples

- `github-actions.yml` — CI gate: the build fails (exit 1) when a table
  is readable with the public anon key. Commit your
  `supabase-rls-guard.config.json` (it contains no key) and add the anon
  key as the `SUPABASE_ANON_KEY` repo secret.
- `../config.example.json` — annotated config shape; prefer the
  `setup` wizard, which confirms ownership and discovers tables from
  your app code with `--code-dir`.
