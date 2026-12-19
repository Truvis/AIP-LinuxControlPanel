#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""tab_latency.py with the panel as uid 65534 (nobody), from root's state directory as
popup_audit_user.py starts it.

  python3 tab_latency_user.py [path to ctrlpanel]
"""
import os, sys

here = os.path.dirname(os.path.abspath(__file__))
cp = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
if not os.path.exists("/var/lib/ctrlpanel"):
    os.makedirs("/var/lib/ctrlpanel/changes", mode=0o700)
    os.chmod("/var/lib/ctrlpanel", 0o700)
os.execv(sys.executable, [sys.executable, os.path.join(here, "tab_latency.py"), cp, "--as-nobody"])
