# Changelog

## 0.1.0 — 2026-12-25
- First release: setup wizard with ownership confirmation, doctor,
  read-only anon probe (count only, never row data), table discovery from
  the PostgREST OpenAPI root with fallback to your own app code
  (.from('table')), launch score, review-first owner-only fix SQL
  generator, public-by-design table allowlist, agent/CI JSON report and
  exit codes (1 = exposed table, 3 = stopped early).
- Safety: service_role/secret/authenticated keys rejected before any
  request; keys only via environment variable; 429 and invalid-key
  answers are hard stops; SQL is generated, never applied.
