"""Validação ponta a ponta do kit do CP: usuários de teste no Keycloak, token de administrador por device
code (senha + OTP), token de enrollment pela API do CP, `everydesk-cli cp enroll/login/hosts` e revogação.
Nunca imprime tokens, senhas, sementes OTP nem o token de enrollment."""

import base64
import hashlib
import hmac
import html.parser
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

instance, cli, work = sys.argv[1:4]
env_file = dict(
    line.split("=", 1)
    for line in open(f"{instance}/instance.env", encoding="utf-8").read().splitlines()
    if "=" in line and not line.startswith("#")
)
CP, SSO, ISSUER = env_file["CP_URL"], env_file["SSO_URL"], env_file["ISSUER"]
CA = f"{instance}/ca-everydesk.pem"
ctx = ssl.create_default_context(cafile=CA)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def opener(jar=None, follow=True):
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    if not follow:
        handlers.append(NoRedirect())
    return urllib.request.build_opener(*handlers)


def request(method, url, data=None, token=None, form=False, op=None):
    headers = {"Accept": "application/json"}
    body = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with (op or opener()).open(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def claims(jwt):
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def step(msg):
    print(f"\n== {msg}", flush=True)


# --- administrador temporário do Keycloak ---------------------------------------------------------
creds = dict(
    line.split(": ", 1)
    for line in open(f"{instance}/credentials/keycloak-bootstrap-admin", encoding="utf-8").read().splitlines()
    if ": " in line
)
status, raw = request("POST", f"{SSO}/realms/master/protocol/openid-connect/token",
                      {"grant_type": "password", "client_id": "admin-cli",
                       "username": creds["usuário"], "password": creds["senha"]}, form=True)
assert status == 200, status
ADMIN = json.loads(raw)["access_token"]


def kc(method, path, data=None):
    status, raw = request(method, f"{SSO}/admin/realms/everydesk{path}", data, token=ADMIN)
    assert 200 <= status < 300, f"{method} {path}: {status} {raw[:200]!r}"
    return json.loads(raw) if raw else None


users = {
    "e2e-admin": {"password": secrets.token_hex(16), "otp": secrets.token_hex(10), "roles": ["everydesk-admin"]},
    "e2e-user": {"password": secrets.token_hex(16), "otp": None, "roles": []},
}
step("usuários de teste no realm everydesk")
for name in users:
    for old in kc("GET", f"/users?username={name}&exact=true"):
        kc("DELETE", f"/users/{old['id']}")
for name, u in users.items():
    credentials = [{"type": "password", "value": u["password"], "temporary": False}]
    if u["otp"]:
        credentials.append({
            "type": "otp",
            "secretData": json.dumps({"value": u["otp"]}),
            "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0,
                                          "period": 30, "algorithm": "HmacSHA1"}),
        })
    kc("POST", "/users", {"username": name, "enabled": True, "firstName": name, "lastName": "E2E",
                          "email": f"{name}@e2e.invalid", "emailVerified": True,
                          "groups": ["/everydesk-usuarios"], "credentials": credentials})
    uid = kc("GET", f"/users?username={name}&exact=true")[0]["id"]
    u["id"] = uid
    if u["roles"]:
        role = kc("GET", "/roles/everydesk-admin")
        kc("POST", f"/users/{uid}/role-mappings/realm", [role])
    print(f"{name}: criado{' com OTP e papel everydesk-admin' if u['otp'] else ''}")


def totp(seed):
    counter = int(time.time()) // 30
    mac = hmac.new(seed.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


class Forms(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "fields": {}})
        elif tag == "input" and self.forms and a.get("name"):
            if a.get("type") not in ("submit", "button") or a.get("name") == "login":
                self.forms[-1]["fields"][a["name"]] = a.get("value", "")


def browser_approve(url, name):
    """O que a pessoa faria no navegador: abrir o endereço do device code, entrar e, se houver, OTP."""
    u = users[name]
    jar = http.cookiejar.CookieJar()
    op = opener(jar)
    with op.open(url, timeout=30) as resp:
        page = resp.read().decode()
    for _ in range(5):
        parser = Forms()
        parser.feed(page)
        if not parser.forms:
            break
        wanted = ("password", "otp", "user_code", "code")
        form = next((f for f in parser.forms if any(k in f["fields"] for k in wanted)), parser.forms[0])
        fields = dict(form["fields"])
        if "password" in fields:
            fields.update({"username": name, "password": u["password"], "credentialId": ""})
        elif "otp" in fields:
            fields.update({"otp": totp(u["otp"])})
        elif "code" in fields and 'name="accept"' in page:
            # Tela de consentimento do device code: a pessoa confirma que o dispositivo é dela.
            fields["accept"] = "Sim"
        elif "user_code" not in fields:
            break
        action = urllib.parse.urljoin(url, form["action"].replace("&amp;", "&"))
        req = urllib.request.Request(action, data=urllib.parse.urlencode(fields).encode(), method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with op.open(req, timeout=30) as resp:
            page = resp.read().decode()
    title = re.search(r"<title>(.*?)</title>", page, re.S)
    return title.group(1).strip() if title else "(sem título)"


# --- token de administrador por device code (senha + OTP) ------------------------------------------
step("administrador obtém token por device code (senha + OTP)")
status, raw = request("POST", f"{ISSUER}/protocol/openid-connect/auth/device",
                      {"client_id": "everydesk-app", "scope": "openid offline_access"}, form=True)
assert status == 200, (status, raw[:200])
device = json.loads(raw)
print("página final:", browser_approve(device["verification_uri_complete"], "e2e-admin"))
# Como um app de verdade: o token só é pedido no próximo intervalo de consulta (RFC 8628), segundos
# depois do login; o `amr` precisa continuar valendo até lá.
time.sleep(device.get("interval", 5) + 1)
status, raw = request("POST", f"{ISSUER}/protocol/openid-connect/token",
                      {"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                       "device_code": device["device_code"], "client_id": "everydesk-app"}, form=True)
assert status == 200, (status, raw[:200])
tokens = json.loads(raw)
access = tokens["access_token"]
c = claims(access)
aud = c.get("aud")
print("claims:", sorted(c)); print("aud:", aud, "| amr:", c.get("amr"), "| realm roles:", sorted(c.get("realm_access", {}).get("roles", [])),
      "| groups:", c.get("groups"), "| refresh offline:", claims(tokens["refresh_token"]).get("typ"))

# --- enrollment pela API do CP --------------------------------------------------------------------
step("token de enrollment pela API do CP (POST /v1/admin/enrollment-tokens)")
status, raw = request("POST", f"{CP}/v1/admin/enrollment-tokens", {"kind": "client", "valid_hours": 1},
                      token=access)
print("HTTP", status)
assert status == 201, raw[:300]
enroll = json.loads(raw)
print("kind:", enroll["kind"], "| expira:", enroll["expires_at"])

cli_env = dict(os.environ, SSL_CERT_FILE=CA)
cfg = f"{work}/cli"
base = [cli, "--config-dir", cfg, "cp"]

step("everydesk-cli cp enroll (token pela entrada padrão)")
r = subprocess.run(base + ["enroll", "--url", CP, "--name", "e2e-cli"], input=enroll["token"] + "\n",
                   capture_output=True, text=True, env=cli_env, timeout=60)
print("saída:", r.returncode, r.stdout.strip(), r.stderr.strip()[-300:])
assert r.returncode == 0
device_id = r.stdout.strip().rsplit(" ", 1)[-1]
del enroll

step("everydesk-cli cp login (device code aprovado como e2e-user)")
p = subprocess.Popen(base + ["login"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=cli_env)
line = p.stdout.readline().strip()
m = re.match(r"Abra (\S+) e digite o código (\S+)", line)
assert m, line
print("CLI pediu:", m.group(1).split("?")[0], "+ código")
print("página final:", browser_approve(m.group(1), "e2e-user"))
out, err = p.communicate(timeout=120)
print("saída:", p.returncode, out.strip(), err.strip()[-300:])
assert p.returncode == 0

step("everydesk-cli cp hosts (bearer do usuário, com renovação pelo refresh token do cofre)")
r = subprocess.run(base + ["hosts"], capture_output=True, text=True, env=cli_env, timeout=60)
print("saída:", r.returncode, repr(r.stdout.strip()) or "(nenhum host liberado)", r.stderr.strip()[-300:])
assert r.returncode == 0

step("revogação do dispositivo pelo administrador")
status, raw = request("POST", f"{CP}/v1/admin/devices/{device_id}/revoke", {}, token=access)
print("HTTP", status, raw[:120].decode(errors="replace"))
assert status == 204


def sql(query):
    # O podman precisa do XDG_RUNTIME_DIR real (o deste barramento privado é outro).
    home = os.environ["HOME"]
    penv = dict(os.environ, XDG_RUNTIME_DIR=os.environ["E2E_PODMAN_RUNTIME"],
                DBUS_SESSION_BUS_ADDRESS=os.environ["E2E_PODMAN_DBUS"],
                XDG_DATA_HOME=f"{home}/.local/share", XDG_CONFIG_HOME=f"{home}/.config")
    r = subprocess.run(["podman", "exec", "everydesk-cp-postgres", "psql", "-U", "postgres", "-d", "everydesk",
                        "-AtF", " ", "-c", query], capture_output=True, text=True, timeout=30, env=penv)
    if r.returncode:
        print("   psql:", r.stderr.strip()[-200:])
    return r.stdout.strip().splitlines()


print("dispositivos no CP (tipo estado):", sql("select kind, status from devices order by 1, 2"))
print("eventos de auditoria (tipo qtd):", sql("select type, count(*) from events group by type order by type"))
print("IPs de origem registrados:", sql("select distinct host(source_ip) from events where source_ip is not null"))

step("limpeza dos usuários de teste")
for name, u in users.items():
    kc("DELETE", f"/users/{u['id']}")
    print(f"{name}: removido")
print("\nE2E OK")
