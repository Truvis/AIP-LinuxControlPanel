#!/usr/bin/env python3
# Copyright (c) 2026 TRUValue Information Security
# truvis.thornton@truv.is
# https://truv.is
# SPDX-License-Identifier: MIT
"""popup_audit.py with the panel as uid 65534 (nobody): what a person without sudo sees, every
screen, popup and action key read and checked the same way. The walker itself stays root (it
starts the panel through setpriv), and never accepts the offer to restart as root.

  python3 popup_audit_user.py [path to ctrlpanel]
"""
import os, sys

here = os.path.dirname(os.path.abspath(__file__))
cp = sys.argv[1] if len(sys.argv) > 1 else "/work/ctrlpanel"
# as on a system where root has applied a change: the panel's state directory is root's alone
# (0700). In a fresh container it is missing, and the change history then reads as empty to
# anyone, which hides what a person without sudo meets there.
if not os.path.exists("/var/lib/ctrlpanel"):
    os.makedirs("/var/lib/ctrlpanel/changes", mode=0o700)
    os.chmod("/var/lib/ctrlpanel", 0o700)
os.execv(sys.executable, [sys.executable, os.path.join(here, "popup_audit.py"), cp, "2", "", "--as-nobody"])
