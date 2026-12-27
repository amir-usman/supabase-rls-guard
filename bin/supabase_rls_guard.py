#!/usr/bin/env python3
"""Clone-and-run entry point: python3 bin/supabase_rls_guard.py check"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from supabase_rls_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
