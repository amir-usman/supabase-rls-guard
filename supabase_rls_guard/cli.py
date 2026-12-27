"""Command line: setup wizard, doctor, check, fix-sql, discover."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core import GuardError, classify_key, scan, validate_config
from .discover import tables_from_code
from .fix import fix_sql

DEFAULT_CONFIG = "supabase-rls-guard.config.json"


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return validate_config(json.load(f))
    except FileNotFoundError:
        raise GuardError(f"Config not found: {path}. Run `setup` first.")
    except json.JSONDecodeError as e:
        raise GuardError(f"Config is not valid JSON: {e}")


def _key(cfg):
    key = os.environ.get(cfg["anon_key_env"], "")
    if not key:
        raise GuardError(
            f"Environment variable {cfg['anon_key_env']} is not set. "
            f"Export your public anon/publishable key there; never put it in the config file.")
    classify_key(key)
    return key


def cmd_setup(args, input_fn=input):
    print("Supabase RLS Guard setup — only ever scan a project you own.")
    url = args.url or input_fn("Project URL (https://<project-ref>.supabase.co): ").strip()
    env = args.anon_key_env or (input_fn("Env var holding your anon key [SUPABASE_ANON_KEY]: ").strip()
                                or "SUPABASE_ANON_KEY")
    tables = [t.strip() for t in (args.tables or "").split(",") if t.strip()]
    if not tables and args.code_dir:
        tables = tables_from_code(args.code_dir)
        print(f"Found {len(tables)} table name(s) in your code: {', '.join(tables) or 'none'}")
    if not tables:
        raw = input_fn("Table names to check, comma separated (blank = try discovery): ").strip()
        tables = [t.strip() for t in raw.split(",") if t.strip()]
    public = [t.strip() for t in (args.public_tables or "").split(",") if t.strip()]
    owner = args.owner_column or (input_fn("Owner column for fix SQL [user_id]: ").strip() or "user_id")
    if args.i_own_this_project:
        own = True
    else:
        own = input_fn("Type YES to confirm this is your own project: ").strip() == "YES"
    if not own:
        raise GuardError("Ownership not confirmed; nothing written.")
    cfg = validate_config({
        "project_url": url, "anon_key_env": env, "tables": tables,
        "public_tables": public, "owner_column": owner, "i_own_this_project": True,
    })
    if os.path.exists(args.config) and not args.force:
        raise GuardError(f"{args.config} already exists. Re-run with --force to overwrite.")
    with open(args.config, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    print(f"Wrote {args.config} (no key stored in it).")
    print(f"Next: export {env}='<your anon/publishable key>'  then  supabase-rls-guard check")
    return 0


def cmd_doctor(args):
    cfg = _load(args.config)
    print(f"Config OK: {cfg['project_url']}  tables={cfg['tables'] or 'discovery'}")
    try:
        key = _key(cfg)
        print(f"Key OK: {cfg['anon_key_env']} holds a {classify_key(key)} key (value not shown).")
    except GuardError as e:
        print(f"Key problem: {e}")
        return 2
    print("Doctor passed. Run `check` for the read-only probe.")
    return 0


def cmd_check(args):
    cfg = _load(args.config)
    if args.code_dir:
        found = tables_from_code(args.code_dir)
        cfg["tables"] = sorted(set(cfg["tables"]) | set(found))
    report = scan(cfg, _key(cfg), delay=args.delay)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Launch score: {report['launch_score']}/100  "
              f"({report['tables_checked']} table(s) checked, discovery: {report['discovery']})")
        for r in report["results"]:
            rows = "" if r["visible_rows"] is None else f"  rows visible: {r['visible_rows']}"
            print(f"[{r['severity'].upper():8}] {r['table']}: {r['status']}{rows}")
            print(f"           {r['detail']}")
        if report["stopped_early"]:
            print(f"STOPPED EARLY: {report['stopped_early']}")
        print(report["next_step"])
    if report["stopped_early"]:
        return 3
    return 1 if report["exposed_tables"] else 0


def cmd_fix_sql(args):
    cfg = _load(args.config)
    tables = [t.strip() for t in (args.tables or "").split(",") if t.strip()]
    if not tables:
        report = scan(cfg, _key(cfg), delay=args.delay)
        tables = report["exposed_tables"]
        if not tables:
            print("-- No exposed tables found; no fix SQL needed.")
            return 0
    sql = fix_sql(tables, owner_column=cfg["owner_column"],
                  public_tables=cfg["public_tables"])
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(sql)
        print(f"Wrote {args.out}. Review it before applying; this tool never applies SQL.")
    else:
        print(sql)
    return 0


def cmd_discover(args):
    names = tables_from_code(args.code_dir)
    print(json.dumps(names) if args.json else "\n".join(names))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="supabase-rls-guard",
                                description="Check whether your own Supabase tables are readable "
                                            "with the public anon key, and generate fix SQL.")
    p.add_argument("--version", action="version", version=f"supabase-rls-guard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="interactive setup wizard")
    s.add_argument("--config", default=DEFAULT_CONFIG)
    s.add_argument("--url"); s.add_argument("--anon-key-env")
    s.add_argument("--tables", help="comma separated table names")
    s.add_argument("--public-tables", help="tables that are public by design")
    s.add_argument("--owner-column"); s.add_argument("--code-dir",
                   help="scan your app code for .from('table') names")
    s.add_argument("--i-own-this-project", action="store_true")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_setup)

    for name, fn, help_ in (("doctor", cmd_doctor, "validate config and key"),
                            ("check", cmd_check, "read-only anon probe (CI gate)"),
                            ("fix-sql", cmd_fix_sql, "generate review-first fix SQL")):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--config", default=DEFAULT_CONFIG)
        if name in ("check", "fix-sql"):
            sp.add_argument("--delay", type=float, default=0.25,
                            help="seconds between probes (rate-limit friendly)")
        if name == "check":
            sp.add_argument("--json", action="store_true", help="agent/CI readable report")
            sp.add_argument("--code-dir", help="also discover tables from your app code")
        if name == "fix-sql":
            sp.add_argument("--tables", help="comma separated; default: run check first")
            sp.add_argument("--out", help="write SQL to this file instead of stdout")
        sp.set_defaults(fn=fn)

    d = sub.add_parser("discover", help="list table names used in your app code")
    d.add_argument("--code-dir", default=".")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_discover)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except GuardError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
