"""Core checks for Supabase RLS Guard.

Safety model:
- Only the project owner's own project, confirmed in setup.
- Only the public anon/publishable key, read from an environment variable.
  service_role / secret / authenticated keys are rejected before any request.
- Read-only probes only: GET with limit=0 and Prefer: count=exact, so the
  response carries a row count and never row data. No write probe ever.
- 429 and invalid-key errors are hard stops. A 42501 permission-denied
  answer means the anon role has no grant on that table: protected.
"""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

SENSITIVE_HINTS = (
    "user", "profile", "email", "order", "payment", "invoice", "customer",
    "message", "note", "document", "file", "token", "secret", "password",
    "address", "phone", "booking", "subscription", "wallet", "private",
)
TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")


class GuardError(Exception):
    pass


class HardStop(GuardError):
    """Stop the whole scan: rate limited or the key itself is invalid."""


def validate_project_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    p = urllib.parse.urlparse(url)
    if p.scheme != "https" or not p.netloc:
        raise GuardError("Project URL must look like https://<project-ref>.supabase.co")
    if p.username or p.password or p.query or p.fragment:
        raise GuardError("Project URL must not contain credentials or a query string")
    if p.path not in ("", "/"):
        raise GuardError("Project URL should have no path, e.g. https://<project-ref>.supabase.co")
    host = p.hostname or ""
    if not (host.endswith(".supabase.co") or host.endswith(".supabase.in")):
        raise GuardError("Project URL host must be a Supabase project host (*.supabase.co)")
    return url


def classify_key(key: str) -> str:
    """Return 'anon' or 'publishable'; reject anything stronger."""
    key = (key or "").strip()
    if not key:
        raise GuardError("Anon key environment variable is empty")
    if key.startswith("sb_publishable_"):
        return "publishable"
    if key.startswith("sb_secret_"):
        raise GuardError("That is a secret key. This tool only accepts the public anon/publishable key.")
    parts = key.split(".")
    if len(parts) == 3:
        try:
            payload = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload))
        except Exception:
            raise GuardError("Key looks like a JWT but its payload cannot be read; refusing to use it")
        role = claims.get("role")
        if role == "anon":
            return "anon"
        raise GuardError(
            f"Key role is {role!r}, not 'anon'. service_role/authenticated keys are never accepted."
        )
    raise GuardError("Unrecognised key format; expected an anon JWT or sb_publishable_ key")


def validate_config(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise GuardError("Config must be a JSON object")
    if cfg.get("i_own_this_project") is not True:
        raise GuardError("Config must confirm i_own_this_project: true (only scan your own project)")
    cfg["project_url"] = validate_project_url(cfg.get("project_url", ""))
    env = cfg.get("anon_key_env", "SUPABASE_ANON_KEY")
    if not ENV_RE.match(env or ""):
        raise GuardError("anon_key_env must be an environment variable NAME like SUPABASE_ANON_KEY")
    cfg["anon_key_env"] = env
    for field in ("tables", "public_tables"):
        vals = cfg.get(field) or []
        if not isinstance(vals, list) or any(not TABLE_RE.match(str(v)) for v in vals):
            raise GuardError(f"{field} must be a list of plain table names")
        cfg[field] = sorted(set(vals))
    owner = cfg.get("owner_column", "user_id")
    if not TABLE_RE.match(owner or ""):
        raise GuardError("owner_column must be a plain column name")
    cfg["owner_column"] = owner
    # A pasted key in config is a leak waiting to happen: refuse it.
    blob = json.dumps(cfg)
    if "eyJ" in blob or "sb_secret_" in blob or "sb_publishable_" in blob:
        raise GuardError("Config appears to contain a key value. Keep keys in environment variables only.")
    return cfg


def _request(opener, method, url, key, timeout=15):
    headers = {"apikey": key, "Accept": "application/json"}
    if not key.startswith("sb_publishable_"):
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, method=method, headers=headers)
    req.add_header("Prefer", "count=exact")
    try:
        with opener(req, timeout=timeout) as resp:
            body = resp.read(200_000)
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read(200_000)
    except urllib.error.URLError as e:
        raise GuardError(f"Network error reaching project: {e.reason}")


def discover_tables(cfg, key, opener=None):
    """Try the PostgREST OpenAPI root. Newer Supabase projects refuse this
    for anon keys (401) — that is expected, not an error: fall back to the
    configured/code-discovered table list."""
    opener = opener or urllib.request.urlopen
    status, _h, body = _request(opener, "GET", cfg["project_url"] + "/rest/v1/", key)
    if status == 429:
        raise HardStop("Rate limited (429) during discovery. Stopping; retry later.")
    if status in (401, 403):
        return [], "openapi_unavailable_for_anon"
    if status != 200:
        return [], f"openapi_status_{status}"
    try:
        spec = json.loads(body)
    except Exception:
        return [], "openapi_unparsable"
    names = set()
    for path in (spec.get("paths") or {}):
        name = path.strip("/")
        if name and not name.startswith("rpc/") and TABLE_RE.match(name):
            names.add(name)
    for name in (spec.get("definitions") or {}):
        if TABLE_RE.match(name):
            names.add(name)
    return sorted(names), "openapi"


def parse_count(headers) -> int | None:
    cr = headers.get("Content-Range") or headers.get("content-range") or ""
    m = re.search(r"/(\d+|\*)$", cr.strip())
    if not m or m.group(1) == "*":
        return None
    return int(m.group(1))


def probe_table(cfg, key, table, opener=None, sleep=time.sleep, delay=0.25):
    opener = opener or urllib.request.urlopen
    if not TABLE_RE.match(table):
        raise GuardError(f"Unsafe table name: {table!r}")
    url = f"{cfg['project_url']}/rest/v1/{urllib.parse.quote(table)}?select=*&limit=0"
    status, headers, body = _request(opener, "GET", url, key)
    if delay:
        sleep(delay)
    public = table in cfg.get("public_tables", [])
    base = {"table": table, "http_status": status, "declared_public": public}
    if status == 429:
        raise HardStop("Rate limited (429). Stopping the scan; retry later.")
    if status in (200, 206):
        count = parse_count(headers)
        if count is None:
            return {**base, "status": "inconclusive", "visible_rows": None,
                    "severity": "medium",
                    "detail": "Anon request succeeded but no row count was returned."}
        if count > 0:
            sensitive = any(h in table.lower() for h in SENSITIVE_HINTS)
            sev = "info" if public else ("critical" if sensitive else "high")
            return {**base, "status": "exposed" if not public else "public_by_design",
                    "visible_rows": count, "severity": sev,
                    "detail": f"Anyone with the public anon key can read {count} row(s)."}
        return {**base, "status": "no_rows_visible", "visible_rows": 0,
                "severity": "info",
                "detail": "No rows visible to anon. Note: an empty but open table looks the same; "
                          "confirm RLS in the dashboard."}
    # Error answers: read the PostgREST code, never echo secrets.
    code = ""
    try:
        code = str(json.loads(body).get("code", ""))
    except Exception:
        pass
    if code == "42501" or status in (401, 403) and code in ("42501",):
        return {**base, "status": "protected_no_grant", "visible_rows": None,
                "severity": "info",
                "detail": "Anon role has no grant on this table (42501)."}
    if status == 404:
        return {**base, "status": "not_found", "visible_rows": None,
                "severity": "low",
                "detail": "Table not found via the Data API (wrong name or not exposed)."}
    if status in (401, 403):
        raise HardStop(
            f"HTTP {status} with code {code or 'unknown'} — the key may be invalid. "
            "Stopping instead of guessing.")
    return {**base, "status": "inconclusive", "visible_rows": None,
            "severity": "medium", "detail": f"Unexpected HTTP {status} (code {code or 'n/a'})."}


def launch_score(results) -> int:
    score = 100
    for r in results:
        score -= {"critical": 40, "high": 25, "medium": 8, "low": 3, "info": 0}[r["severity"]]
    return max(0, score)


def scan(cfg, key, tables=None, opener=None, sleep=time.sleep, delay=0.25):
    classify_key(key)
    discovered, source = ([], "configured")
    if tables is None:
        discovered, source = discover_tables(cfg, key, opener=opener)
        tables = sorted(set(discovered) | set(cfg.get("tables", [])))
    results, stopped = [], None
    for table in tables:
        try:
            results.append(probe_table(cfg, key, table, opener=opener, sleep=sleep, delay=delay))
        except HardStop as e:
            stopped = str(e)
            break
    exposed = [r for r in results if r["status"] == "exposed"]
    return {
        "tool": "supabase-rls-guard", "version": "0.1.0",
        "project_host": urllib.parse.urlparse(cfg["project_url"]).hostname,
        "discovery": source, "tables_checked": len(results),
        "tables_requested": len(tables),
        "exposed_tables": [r["table"] for r in exposed],
        "launch_score": launch_score(results) if results else None,
        "stopped_early": stopped,
        "results": results,
        "next_step": ("Run `fix-sql` and review the SQL before applying it in your "
                      "Supabase SQL editor." if exposed else
                      "No exposed table found in this check. This is not a full audit: "
                      "authenticated policies, storage and functions are not covered."),
    }
