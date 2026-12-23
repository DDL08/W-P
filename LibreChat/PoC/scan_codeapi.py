#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在 LibreChat 资产列表里找直接暴露的 code-interpreter api（默认 3112，scalable 3112-3119）

用法:
    python scan_codeapi.py url.txt                 # 默认扫 3112-3119
    python scan_codeapi.py url.txt 3112            # 只扫 3112

只做一件只读的事：GET http://host:port/v1/health
    —— 该路由在鉴权之前注册（service/src/api-server.ts:52），返回 200(空) = api 可达；
       503 = api 可达但 Redis/存储未就绪。命中写到 codeapi_hits.txt 并打印。
依赖: Python 3.8+ 标准库。
"""
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import ProxyHandler, Request, build_opener

TIMEOUT = 5
lock = threading.Lock()
hits = []
opener = build_opener(ProxyHandler({}))


def host_of(line):
    u = line.strip()
    if not u or u.startswith("#"):
        return None
    if "://" not in u:
        u = "http://" + u
    return urlparse(u).hostname


def probe(host, port):
    base = "http://%s:%d" % (host, port)
    try:
        req = Request(base + "/v1/health", method="GET")
        with opener.open(req, timeout=TIMEOUT) as r:
            return base if r.status == 200 else None
    except HTTPError as e:
        if e.code == 503:          # 服务在，只是 Redis/存储没就绪
            return base + " (503)"
        return None
    except Exception:
        return None


def main():
    if len(sys.argv) < 2:
        print("用法: python scan_codeapi.py url.txt [port...]")
        return 2
    path = sys.argv[1]
    ports = [int(x) for x in sys.argv[2:]] or list(range(3112, 3120))
    hosts, seen = [], set()
    for line in open(path, "r", encoding="utf-8", errors="ignore"):
        h = host_of(line)
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)
    print("[*] hosts=%d ports=%s" % (len(hosts), ports))
    out = open("codeapi_hits.txt", "a", encoding="utf-8")

    def task(item):
        r = probe(*item)
        if r:
            with lock:
                hits.append(r)
                out.write(r + "\n")
                out.flush()
                print("[+] %s" % r)
        return r

    jobs = [(h, p) for h in hosts for p in ports]
    with ThreadPoolExecutor(max_workers=200) as pool:
        list(pool.map(task, jobs))
    out.close()
    print("[*] done hits=%d -> codeapi_hits.txt" % len(hits))
    return 0


if __name__ == "__main__":
    sys.exit(main())
