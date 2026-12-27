"""Discover table names from your own app code.

Newer Supabase projects no longer list tables to the anon key, so the
names your app already uses (.from('todos'), from("profiles")) are the
surest list. Local files only; nothing is uploaded anywhere.
"""
from __future__ import annotations

import os
import re

from .core import TABLE_RE

PATTERNS = (
    re.compile(r"""\.from\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)"""),
    re.compile(r"""from\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\)"""),
)
EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".py", ".dart", ".swift", ".kt"}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "__pycache__", ".venv", "venv"}


def tables_from_code(root: str, max_files=2000) -> list[str]:
    names, seen = set(), 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if os.path.splitext(fn)[1] not in EXTS:
                continue
            seen += 1
            if seen > max_files:
                return sorted(names)
            try:
                with open(os.path.join(dirpath, fn), encoding="utf-8", errors="ignore") as f:
                    text = f.read(1_000_000)
            except OSError:
                continue
            for pat in PATTERNS:
                for m in pat.finditer(text):
                    if TABLE_RE.match(m.group(1)):
                        names.add(m.group(1))
    return sorted(names)
