#!/usr/bin/env python3
"""Sign dist/keywitness-firefox.xpi with addons.mozilla.org (unlisted channel: signed, not listed in the store).

Credentials come from the vault at run time (`vault-get "<item>" username|password`): JWT issuer and secret.
Nothing is printed except progress and the output path.
Usage: sign-firefox-addon.py [xpi] [out]
"""
import base64, hashlib, hmac, json, os, secrets, subprocess, sys, time, urllib.error, urllib.request

ITEM = os.environ.get("AMO_VAULT_ITEM", "KeyWitness - addons.mozilla.org API (JWT)")
API = "https://addons.mozilla.org/api/v5"
XPI = sys.argv[1] if len(sys.argv) > 1 else "dist/keywitness-firefox.xpi"
OUT = sys.argv[2] if len(sys.argv) > 2 else "dist/keywitness-firefox-signed.xpi"


def vault(field):
    return subprocess.run(["vault-get", ITEM, field], check=True, capture_output=True, text=True).stdout.strip()


ISS, SECRET = vault("username"), vault("password")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def token():
    now = int(time.time())
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64u(json.dumps({"iss": ISS, "jti": secrets.token_hex(16), "iat": now, "exp": now + 60}).encode())
    sig = b64u(hmac.new(SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def call(method, path, data=None, ctype=None, raw=False):
    url = path if path.startswith("http") else API + path
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "JWT " + token())
    if ctype:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            body = r.read()
            return body if raw else json.loads(body or b"{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')[:2000]}")


def multipart(fields, file_field, file_name, file_bytes):
    b = "----keywitness" + secrets.token_hex(8)
    out = b""
    for k, v in fields.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    out += (f'--{b}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{file_name}"\r\n'
            "Content-Type: application/x-xpinstall\r\n\r\n").encode() + file_bytes + f"\r\n--{b}--\r\n".encode()
    return out, f"multipart/form-data; boundary={b}"


manifest = json.loads(__import__("zipfile").ZipFile(XPI).read("manifest.json"))
guid, version = manifest["browser_specific_settings"]["gecko"]["id"], manifest["version"]
print(f"uploading {XPI} ({guid} {version})")
body, ctype = multipart({"channel": "unlisted"}, "upload", os.path.basename(XPI), open(XPI, "rb").read())
up = call("POST", "/addons/upload/", body, ctype)
for _ in range(60):
    if up.get("processed"):
        break
    time.sleep(5)
    up = call("GET", f"/addons/upload/{up['uuid']}/")
if not up.get("valid"):
    msgs = (up.get("validation") or {}).get("messages", [])
    for m in msgs:
        print(f"  {m.get('type')}: {m.get('message')} {m.get('file') or ''}")
    sys.exit("validation failed")
print("validated")

existing = urllib.request.Request(f"{API}/addons/addon/{guid}/")
existing.add_header("Authorization", "JWT " + token())
try:
    urllib.request.urlopen(existing, timeout=60)
    ver = call("POST", f"/addons/addon/{guid}/versions/", json.dumps({"upload": up["uuid"]}).encode(), "application/json")
except urllib.error.HTTPError as e:
    if e.code not in (401, 403, 404):
        sys.exit(f"lookup {guid}: HTTP {e.code}")
    addon = call("PUT", f"/addons/addon/{guid}/", json.dumps({"version": {"upload": up["uuid"]}}).encode(), "application/json")
    ver = addon.get("latest_unlisted_version") or addon.get("version") or {}
vid = ver["id"]
print(f"version {vid} created; waiting for signature")
for _ in range(120):
    v = call("GET", f"/addons/addon/{guid}/versions/{vid}/")
    f = v.get("file") or {}
    if f.get("status") == "public" and f.get("url"):
        open(OUT, "wb").write(call("GET", f["url"], raw=True))
        print(f"signed: {OUT}")
        sys.exit(0)
    time.sleep(10)
sys.exit("timed out waiting for the signature (check the Developer Hub)")
