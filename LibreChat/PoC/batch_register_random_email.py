import json
import os
import random
import re
import string
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# ==================== 配置变量(直接在这里改) ====================
URL_FILE = r"urls.txt"          # URL 列表文件, 一行一个
THREADS = 10                   # 并发线程数
TIMEOUT = 10                   # 单请求超时秒数
EMAIL_DOMAIN = "example.com"   # 注册邮箱域名
CHECK_ONLY = False             # True=只探测 /api/config, 不注册
FORCE = False                  # True=非 LibreChat 或探测失败也尝试注册
INSECURE = True                # True=忽略 TLS 证书错误
PROXY = None                   # HTTP(S) 代理, 如 "http://127.0.0.1:8080"; 不用填 None
XFF = False                    # True=每个请求伪造不同 X-Forwarded-For, 绕过 IP 限流
OUTDIR = "."                   # 输出目录
# ================================================================

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

BASE_HEADERS = {
    "User-Agent": UA,
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
}

print_lock = threading.Lock()


def log(msg):
    with print_lock:
        print(msg, flush=True)


def rand_token(n):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def normalize_url(raw):
    u = raw.strip()
    if not u or u.startswith("#"):
        return None
    if not re.match(r"^https?://", u, re.I):
        u = "http://" + u
    return u.rstrip("/")


def new_creds():
    tag = rand_token(10)
    pwd = "Lc!" + rand_token(12) + "9"
    return {
        "email": "lc_%s@%s" % (tag, EMAIL_DOMAIN),
        "name": "lc" + tag[:6],
        "username": "lc" + tag[:10],
        "password": pwd,
        "confirm_password": pwd,
    }


def maybe_xff():
    """XFF: 每个请求伪造不同 X-Forwarded-For, 绕过目标基于 IP 的注册/登录限流。"""
    if not XFF:
        return None
    return "%d.%d.%d.%d" % (random.randint(1, 223), random.randint(0, 255),
                            random.randint(0, 255), random.randint(1, 254))


def session_for(base):
    s = requests.Session()
    s.verify = not INSECURE
    s.headers.update(BASE_HEADERS)
    if PROXY:
        s.proxies.update({"http": PROXY, "https": PROXY})
    return s


def json_or_text(resp, limit=300):
    try:
        data = resp.json()
        if isinstance(data, (dict, list)):
            return json.dumps(data, ensure_ascii=False)[:limit]
    except Exception:
        pass
    return (resp.text or "").replace("\n", " ")[:limit]


def probe_config(sess, base):
    """返回 (is_librechat, registration_enabled, detail)"""
    hdrs = dict(BASE_HEADERS)
    xff = maybe_xff()
    if xff:
        hdrs["X-Forwarded-For"] = xff
    try:
        r = sess.get(base + "/api/config", headers=hdrs, timeout=TIMEOUT, allow_redirects=True)
    except requests.RequestException as e:
        return False, None, "config_error: %s" % e.__class__.__name__
    if r.status_code != 200:
        return False, None, "config_http_%s" % r.status_code
    try:
        data = r.json()
    except ValueError:
        return False, None, "config_not_json"
    if not isinstance(data, dict):
        return False, None, "config_unexpected"
    is_lc = any(k in data for k in ("appTitle", "serverDomain", "registrationEnabled",
                                    "emailLoginEnabled", "socialLoginEnabled"))
    reg = data.get("registrationEnabled")
    title = data.get("appTitle") or data.get("serverDomain") or ""
    detail = "librechat=%s title=%r registrationEnabled=%s" % (is_lc, title, reg)
    return is_lc, reg, detail


def attempt_register(sess, base):
    creds = new_creds()
    payload = dict(creds)
    hdrs = dict(BASE_HEADERS)
    hdrs["Content-Type"] = "application/json"
    hdrs["Origin"] = base
    hdrs["Referer"] = base + "/login"
    xff = maybe_xff()
    if xff:
        hdrs["X-Forwarded-For"] = xff
    try:
        r = sess.post(base + "/api/auth/register", json=payload, headers=hdrs,
                      timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        return None, creds, "register_error: %s" % e.__class__.__name__

    body = json_or_text(r)
    registered = r.status_code in (200, 201)
    detail = "register_http=%s body=%s" % (r.status_code, body)

    # 明确失败的情况直接返回
    if not registered:
        return False, creds, detail

    # 注册接口对已存在邮箱也返回 200, 因此必须用登录确认账号真实可用
    login_ok, login_detail = attempt_login(sess, base, creds)
    return login_ok, creds, detail + " | " + login_detail


def attempt_login(sess, base, creds):
    hdrs = dict(BASE_HEADERS)
    hdrs["Content-Type"] = "application/json"
    xff = maybe_xff()
    if xff:
        hdrs["X-Forwarded-For"] = xff
    try:
        r = sess.post(base + "/api/auth/login",
                      json={"email": creds["email"], "password": creds["password"]},
                      headers=hdrs, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        return False, "login_error: %s" % e.__class__.__name__
    try:
        data = r.json()
    except ValueError:
        data = {}
    token = data.get("token") if isinstance(data, dict) else None
    user = data.get("user") if isinstance(data, dict) else None
    if r.status_code == 200 and token:
        role = (user or {}).get("role")
        return True, "login=ok role=%s" % role
    msg = ""
    if isinstance(data, dict):
        msg = data.get("message") or data.get("error") or ""
    return False, "login_http=%s msg=%s" % (r.status_code, str(msg)[:120])


def check_one(base):
    result = {
        "url": base,
        "reachable": False,
        "librechat": False,
        "registration_enabled": None,
        "registered": False,
        "login_ok": False,
        "register_ok": False,
        "detail": "",
        "account": None,
    }
    sess = session_for(base)
    is_lc, reg, detail = probe_config(sess, base)
    result["librechat"] = bool(is_lc)
    result["registration_enabled"] = reg
    result["reachable"] = not detail.startswith("config_error")
    result["detail"] = detail

    if CHECK_ONLY:
        return result

    if not is_lc and not FORCE:
        result["detail"] += " | skipped (not LibreChat)"
        return result
    if reg is False and not FORCE:
        result["detail"] += " | skipped (registration disabled)"
        return result

    ok, creds, reg_detail = attempt_register(sess, base)
    result["detail"] += " | " + reg_detail
    result["registered"] = "register_http=200" in reg_detail or "register_http=201" in reg_detail
    result["login_ok"] = bool(ok)
    result["register_ok"] = bool(ok)
    if ok:
        result["account"] = {
            "url": base,
            "email": creds["email"],
            "username": creds["username"],
            "password": creds["password"],
        }
    return result


def load_urls(path):
    seen = set()
    out = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            u = normalize_url(line)
            if u and u not in seen:
                seen.add(u)
                out.append(u)
    return out


def main():
    urls = load_urls(URL_FILE)
    if not urls:
        print("[-] 没有读到有效 URL")
        return 1
    print("[*] 目标数量: %d, 线程: %d, 超时: %ss, 模式: %s"
          % (len(urls), THREADS, TIMEOUT,
             "仅探测" if CHECK_ONLY else "注册验证"))

    results = []
    with ThreadPoolExecutor(max_workers=max(1, THREADS)) as pool:
        futures = {pool.submit(check_one, u): u for u in urls}
        done = 0
        for fut in as_completed(futures):
            done += 1
            try:
                r = fut.result()
            except Exception as e:  # 兜底, 不让单目标异常中断
                r = {"url": futures[fut], "reachable": False, "librechat": False,
                     "registration_enabled": None, "register_ok": False,
                     "detail": "unexpected: %r" % e, "account": None}
            results.append(r)

            if r["register_ok"]:
                tag = "[+] 可注册可登录"
            elif r["registration_enabled"] is True:
                tag = "[~] 开放注册(未确认)"
            elif r["librechat"]:
                tag = "[-] LibreChat/注册关闭"
            else:
                tag = "[?] 非目标/不可达"
            log("%s %s  %s" % (tag, r["url"], r["detail"][:180]))

    results.sort(key=lambda x: (not x["register_ok"], x["url"]))
    ok = [r for r in results if r["register_ok"]]
    openreg = [r for r in results if r["registration_enabled"] is True]

    os.makedirs(OUTDIR, exist_ok=True)
    with open(os.path.join(OUTDIR, "register_results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    with open(os.path.join(OUTDIR, "registerable.txt"), "w", encoding="utf-8") as f:
        for r in ok:
            f.write(r["url"] + "\n")
    with open(os.path.join(OUTDIR, "accounts.json"), "w", encoding="utf-8") as f:
        json.dump([r["account"] for r in ok], f, ensure_ascii=False, indent=2)

    print()
    print("=" * 60)
    print("总数 %d | LibreChat %d | 开放注册 %d | 注册返回成功 %d | 可注册且可登录 %d"
          % (len(results), sum(1 for r in results if r["librechat"]),
             len(openreg), sum(1 for r in results if r.get("registered")), len(ok)))
    print("输出: register_results.json / registerable.txt / accounts.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
