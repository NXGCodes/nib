#!/usr/bin/env python3
"""End-to-end tests: runs nib.php under PHP's built-in server in a throwaway folder.  python3 tests/test.py"""
import http.cookiejar, json, os, re, shutil, subprocess, tempfile, time, urllib.parse, urllib.request, uuid
from pathlib import Path

SRC = (Path(__file__).resolve().parent.parent / "nib.php").read_text()
PW = "correct horse battery"
PORT = 8871
BASE = f"http://127.0.0.1:{PORT}/nib.php"
failures = []

def check(name, ok, extra=""):
    if not ok:
        failures.append(f"{name} {extra}")
    print(("ok   " if ok else "FAIL ") + name)

class Client:
    def __init__(self):
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""
    def raw(self, url, data=None, headers=None):
        try:
            r = self.op.open(urllib.request.Request(url, data=data, headers=headers or {}), timeout=10)
            return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers
    def page(self):
        s, body, _ = self.raw(BASE)
        text = body.decode()
        m = re.search(r'name="csrf" value="(\w+)"|data-csrf="(\w+)"', text)
        self.csrf = (m.group(1) or m.group(2)) if m else ""
        return text
    def login(self, pw):
        self.page()
        self.raw(BASE, urllib.parse.urlencode({"do": "login", "csrf": self.csrf, "password": pw}).encode())
        return "data-csrf" in self.page()
    def get(self, api, **q):
        s, body, h = self.raw(f"{BASE}?api={api}&" + urllib.parse.urlencode(q))
        return s, (json.loads(body) if "json" in h.get("Content-Type", "") else body)
    def post(self, api, csrf=None, files=None, **f):
        b = uuid.uuid4().hex
        out = b""
        for k, v in f.items():
            out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        if files:
            out += f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{files[0]}"\r\nContent-Type: text/plain\r\n\r\n'.encode() + files[1] + b"\r\n"
        out += f"--{b}--\r\n".encode()
        s, body, _ = self.raw(f"{BASE}?api={api}", out, {"Content-Type": f"multipart/form-data; boundary={b}", "X-CSRF-Token": self.csrf if csrf is None else csrf})
        return s, json.loads(body)

def throttle_file(script):
    import hashlib
    php_tmp = subprocess.check_output(["php", "-r", "echo sys_get_temp_dir();"], text=True)
    return Path(php_tmp) / f"nib_{hashlib.sha1(str(script).encode()).hexdigest()}.json"

tmp = Path(tempfile.mkdtemp(prefix="nib-test-")).resolve()
root = tmp / "site"
root.mkdir()
outside = tmp / "site-secret"          # shares the root's name as a prefix on purpose
outside.mkdir()
(outside / "secret.txt").write_text("top secret")
script = root / "nib.php"

def install(password):
    script.write_text(SRC.replace("const PASSWORD = '';", f"const PASSWORD = '{password}';", 1))

install("")
srv = subprocess.Popen(["php", "-d", "opcache.enable=0", "-S", f"127.0.0.1:{PORT}", "-t", str(root)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.8)
    c = Client()
    page = c.page()
    check("no password set: setup screen, no sign-in", "Set a password first" in page and "data-csrf" not in page)
    check("no password set: api refused", c.get("list", path="")[0] == 401)
    install("short")
    check("short password is refused", "Set a password first" in c.page())

    install(PW)
    check("api refused when signed out", c.get("list", path="")[0] == 401)
    check("the old 'password' backdoor is gone", not c.login("password"))
    check("right password signs in", c.login(PW))

    (root / "a.txt").write_text("one\ntwo\n")
    (root / "win.txt").write_bytes(b"one\r\ntwo\r\n")
    (root / "bin.dat").write_bytes(b"\x00\x01\x02")
    (root / "<img src=x onerror=alert(1)>.txt").write_text("x")
    os.symlink(outside, root / "escape")
    os.symlink(outside / "secret.txt", root / "leak.txt")

    s, d = c.get("list", path="")
    names = {i["name"]: i for i in d["items"]}
    check("list works", s == 200 and "a.txt" in names)
    check("outside links are marked blocked", names["escape"]["blocked"] and names["leak.txt"]["blocked"])
    for label, p in [("dot-dot", "../site-secret/secret.txt"), ("nested dot-dot", "x/../../site-secret/secret.txt"), ("link file", "leak.txt"), ("link folder", "escape/secret.txt")]:
        s, d = c.get("read", path=p)
        check(f"cannot read outside via {label}", s in (400, 403, 404) and "top secret" not in json.dumps(d))
        s, d = c.get("download", path=p)
        check(f"cannot download outside via {label}", s in (400, 403, 404))
    check("cannot create outside", c.post("mkfile", path="escape", name="x")[0] == 403 and not (outside / "x").exists())
    check("names with slashes refused", c.post("mkfile", path="", name="../x")[0] == 400)
    check("upload cannot replace a link", c.post("upload", path="", force="1", files=("leak.txt", b"overwritten"))[0] == 409 and (outside / "secret.txt").read_text() == "top secret")
    check("save cannot write through an outside link", c.post("save", path="leak.txt", content="x", force="1")[0] == 403)
    check("writes need the csrf token", c.post("mkfile", csrf="bad", path="", name="no")[0] == 403 and not (root / "no").exists())
    check("writes cannot be GET", c.get("delete", path="a.txt")[0] == 403 and (root / "a.txt").exists())

    s, d = c.get("read", path="a.txt")
    check("read text", d["content"] == "one\ntwo\n" and not d["crlf"])
    s, d2 = c.post("save", path="a.txt", content="one\r\nTHREE\r\n", version=d["version"], crlf="")
    check("save keeps LF endings", s == 200 and (root / "a.txt").read_bytes() == b"one\nTHREE\n")
    s, _ = c.post("save", path="a.txt", content="stale", version=d["version"])
    check("stale save is refused", s == 409 and (root / "a.txt").read_text() == "one\nTHREE\n")
    s, _ = c.post("save", path="a.txt", content="forced", force="1")
    check("forced save works", s == 200 and (root / "a.txt").read_text() == "forced")
    check("save without content does not empty the file", c.post("save", path="a.txt", force="1")[0] == 400 and (root / "a.txt").read_text() == "forced")
    s, d = c.get("read", path="win.txt")
    c.post("save", path="win.txt", content="a\r\nb\r\n", version=d["version"], crlf="1")
    check("save keeps CRLF endings", (root / "win.txt").read_bytes() == b"a\r\nb\r\n")
    check("binary file is not opened", c.get("read", path="bin.dat")[0] == 415)

    check("new folder", c.post("mkdir", path="", name="docs")[0] == 200 and (root / "docs").is_dir())
    check("new file", c.post("mkfile", path="docs", name="n.txt")[0] == 200 and (root / "docs/n.txt").is_file())
    check("no overwrite on create", c.post("mkfile", path="", name="a.txt")[0] == 409)
    check("upload", c.post("upload", path="docs", files=("u.txt", b"hello"))[0] == 200 and (root / "docs/u.txt").read_bytes() == b"hello")
    check("upload asks before replacing", c.post("upload", path="docs", files=("u.txt", b"bye"))[0] == 409)
    check("upload replace", c.post("upload", path="docs", force="1", files=("u.txt", b"bye"))[0] == 200 and (root / "docs/u.txt").read_bytes() == b"bye")
    s, body = c.get("download", path="docs/u.txt")
    check("download", s == 200 and body == b"bye")
    check("rename", c.post("rename", path="docs/u.txt", name="v.txt")[0] == 200 and (root / "docs/v.txt").exists())
    check("rename onto existing refused", c.post("rename", path="docs/v.txt", name="n.txt")[0] == 409)
    check("chmod", c.post("chmod", path="docs/v.txt", mode="600")[0] == 200 and oct((root / "docs/v.txt").stat().st_mode)[-3:] == "600")
    check("bad chmod refused", c.post("chmod", path="docs/v.txt", mode="999")[0] == 400)
    os.symlink(outside, root / "docs/out")
    check("delete folder with a link in it", c.post("delete", path="docs")[0] == 200 and not (root / "docs").exists())
    check("...without touching the link target", (outside / "secret.txt").read_text() == "top secret")
    check("delete a link removes only the link", c.post("delete", path="leak.txt")[0] == 200 and (outside / "secret.txt").exists())
    check("top folder cannot be deleted", c.post("delete", path="")[0] == 400 and root.exists())
    for api, extra in [("delete", {}), ("rename", {"name": "z.php"}), ("save", {"content": "x", "force": "1"}), ("chmod", {"mode": "000"})]:
        check(f"editor protects itself from {api}", c.post(api, path="nib.php", **extra)[0] == 400 and script.exists())
    check("remove editor needs the password", c.post("destroy", password="nope")[0] == 403 and script.exists())

    throttle_file(script).unlink(missing_ok=True)
    codes = []
    for _ in range(6):
        other = Client()              # a new cookie jar every time
        other.login("wrong password here")
    locked = Client()
    check("lockout survives new cookies", not locked.login(PW))
    throttle_file(script).unlink(missing_ok=True)

    again = Client()
    again.login(PW)
    check("remove editor deletes the file", again.post("destroy", password=PW)[0] == 200 and not script.exists())
finally:
    srv.terminate()
    throttle_file(script).unlink(missing_ok=True)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{len(failures)} failed" + ("".join("\n  " + f for f in failures)))
raise SystemExit(1 if failures else 0)
