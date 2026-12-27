import base64
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from supabase_rls_guard.cli import main
from supabase_rls_guard.core import (GuardError, HardStop, classify_key,
                                     probe_table, scan, validate_config)
from supabase_rls_guard.discover import tables_from_code
from supabase_rls_guard.fix import fix_sql


def jwt(role):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256'})}.{b64({'role': role})}.signature"


CFG = validate_config({
    "project_url": "https://example.supabase.co", "anon_key_env": "SUPABASE_ANON_KEY",
    "tables": ["orders", "blog_posts"], "public_tables": ["blog_posts"],
    "owner_column": "user_id", "i_own_this_project": True,
})


class FakeResp:
    def __init__(self, status, headers=None, body=b"[]"):
        self.status, self.headers, self._body = status, headers or {}, body
    def read(self, n=-1):
        return self._body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def opener_for(mapping):
    def opener(req, timeout=15):
        assert req.get_method() == "GET", "write probe attempted!"
        assert "limit=0" in req.full_url or req.full_url.endswith("/rest/v1/")
        for frag, resp in mapping.items():
            if req.full_url.endswith(frag) or (not frag.endswith("/") and frag in req.full_url):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        raise AssertionError(f"unexpected URL {req.full_url}")
    return opener


class KeyTests(unittest.TestCase):
    def test_anon_and_publishable_ok(self):
        self.assertEqual(classify_key(jwt("anon")), "anon")
        self.assertEqual(classify_key("sb_publishable_abc"), "publishable")

    def test_strong_keys_rejected(self):
        for bad in (jwt("service_role"), jwt("authenticated"), "sb_secret_xyz", "nope", ""):
            with self.assertRaises(GuardError):
                classify_key(bad)

    def test_config_refuses_pasted_key_and_unowned(self):
        with self.assertRaises(GuardError):
            validate_config({**CFG, "tables": [], "project_url": CFG["project_url"],
                             "note": jwt("anon")})
        with self.assertRaises(GuardError):
            validate_config({**CFG, "i_own_this_project": False})

    def test_bad_url_rejected(self):
        with self.assertRaises(GuardError):
            validate_config({**CFG, "project_url": "https://evil.example.com"})


class ProbeTests(unittest.TestCase):
    def probe(self, table, resp):
        return probe_table(CFG, jwt("anon"), table,
                           opener=opener_for({table: resp}), sleep=lambda s: None, delay=0)

    def test_exposed_sensitive_is_critical_count_only(self):
        r = self.probe("orders", FakeResp(200, {"Content-Range": "*/42"}))
        self.assertEqual((r["status"], r["severity"], r["visible_rows"]),
                         ("exposed", "critical", 42))

    def test_public_by_design_is_info(self):
        r = self.probe("blog_posts", FakeResp(200, {"Content-Range": "*/7"}))
        self.assertEqual((r["status"], r["severity"]), ("public_by_design", "info"))

    def test_zero_rows_is_inconclusive_note(self):
        r = self.probe("orders", FakeResp(200, {"Content-Range": "*/0"}))
        self.assertEqual(r["status"], "no_rows_visible")
        self.assertIn("empty but open", r["detail"])

    def test_no_grant_is_protected(self):
        err = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(b'{"code":"42501"}'))
        r = self.probe("orders", err)
        self.assertEqual(r["status"], "protected_no_grant")

    def test_invalid_key_hard_stop(self):
        err = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(b'{"code":"PGRST301"}'))
        with self.assertRaises(HardStop):
            self.probe("orders", err)

    def test_429_hard_stop(self):
        err = urllib.error.HTTPError("u", 429, "x", {}, io.BytesIO(b"{}"))
        with self.assertRaises(HardStop):
            self.probe("orders", err)

    def test_scan_score_and_exit_semantics(self):
        op = opener_for({
            "/rest/v1/": FakeResp(401, {}, b'{"message":"Invalid API key"}'),
            "orders": FakeResp(200, {"Content-Range": "*/3"}),
            "blog_posts": FakeResp(200, {"Content-Range": "*/9"}),
        })
        report = scan(CFG, jwt("anon"), opener=op, sleep=lambda s: None, delay=0)
        self.assertEqual(report["exposed_tables"], ["orders"])
        self.assertEqual(report["discovery"], "openapi_unavailable_for_anon")
        self.assertEqual(report["launch_score"], 60)


class FixAndDiscoverTests(unittest.TestCase):
    def test_fix_sql_owner_only_and_never_applies(self):
        sql = fix_sql(["orders"], owner_column="owner_id")
        self.assertIn("enable row level security", sql)
        self.assertIn('auth.uid() = "owner_id"', sql)
        self.assertIn("Nothing has been applied", sql)

    def test_fix_sql_rejects_injection(self):
        with self.assertRaises(GuardError):
            fix_sql(['orders"; drop table users; --'])

    def test_discover_from_code(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.tsx"), "w") as f:
                f.write("supabase.from('profiles').select(); db.from(\"orders\")")
            self.assertEqual(tables_from_code(d), ["orders", "profiles"])


class CliTests(unittest.TestCase):
    def test_setup_doctor_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "c.json")
            rc = main(["setup", "--config", cfg, "--url", "https://example.supabase.co",
                       "--tables", "orders,notes", "--owner-column", "user_id", "--anon-key-env", "SUPABASE_ANON_KEY", "--i-own-this-project"])
            self.assertEqual(rc, 0)
            with open(cfg) as f:
                saved = json.load(f)
            self.assertNotIn("eyJ", json.dumps(saved))
            self.assertEqual(main(["setup", "--config", cfg, "--url",
                                   "https://example.supabase.co", "--tables", "orders",
                                   "--owner-column", "user_id",
                                   "--anon-key-env", "SUPABASE_ANON_KEY",
                                   "--i-own-this-project"]), 2)
            os.environ["SUPABASE_ANON_KEY"] = jwt("anon")
            self.assertEqual(main(["doctor", "--config", cfg]), 0)
            os.environ["SUPABASE_ANON_KEY"] = jwt("service_role")
            self.assertEqual(main(["doctor", "--config", cfg]), 2)


if __name__ == "__main__":
    unittest.main()
