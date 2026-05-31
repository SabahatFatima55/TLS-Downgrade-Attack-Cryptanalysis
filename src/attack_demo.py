"""
TLS DOWNGRADE ATTACK SIMULATION
=================================
Demonstrates real attack scenarios vs vulnerable and hardened servers
"""
import ssl, socket, os, time, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

project_dir = os.path.expanduser("~/tls_project")
cert = os.path.join(project_dir, "server.crt")
key  = os.path.join(project_dir, "server.key")

results = []

class MinimalHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")
    def log_message(self, *a):
        pass

def start_server(port, ctx):
    srv = HTTPServer(("localhost", port), MinimalHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.6)
    return srv

def try_connect(port, tls_version, name, cipher=None):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
        if cipher:
            try:
                ctx.set_ciphers(cipher)
            except Exception:
                pass
        with socket.create_connection(("localhost", port), timeout=3) as sock:
            with ctx.wrap_socket(sock) as ssock:
                return True, ssock.version(), (ssock.cipher()[0] if ssock.cipher() else "?")
    except Exception as e:
        return False, None, str(e)[:80]

print("\n" + "=" * 60)
print("  PHASE 1 — TLS DOWNGRADE ATTACK SIMULATION")
print("=" * 60)

# VULNERABLE SERVER — accepts TLS 1.2 and below
vuln_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
vuln_ctx.load_cert_chain(cert, key)
try:
    vuln_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
except Exception:
    pass
start_server(4433, vuln_ctx)
print("[+] Vulnerable server  → port 4433 (accepts TLS 1.2+)")

# HARDENED SERVER — TLS 1.3 only
sec_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sec_ctx.load_cert_chain(cert, key)
try:
    sec_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sec_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
except Exception:
    pass
start_server(4434, sec_ctx)
print("[+] Hardened server    → port 4434 (TLS 1.3 only)\n")

attacks = [
    ("POODLE  — TLS 1.2 + RC4-SHA (broken stream)",
     ssl.TLSVersion.TLSv1_2, "RC4-SHA"),
    ("BEAST   — TLS 1.2 + AES-128-CBC (IV predictable)",
     ssl.TLSVersion.TLSv1_2, "AES128-SHA"),
    ("Downgrade — TLS 1.2 + AES-256-CBC (version forced)",
     ssl.TLSVersion.TLSv1_2, "AES256-SHA256"),
]

print("-" * 60)
print("  ATTACKING VULNERABLE SERVER (port 4433)")
print("-" * 60)
vuln_ok = 0
for name, ver, cip in attacks:
    ok, v, info = try_connect(4433, ver, name, cip)
    if ok:
        vuln_ok += 1
        print(f"  [!!!] SUCCESS  {name}")
        print(f"        Negotiated: version={v}  cipher={info}")
        results.append({"server": "VULNERABLE", "attack": name,
                        "result": "SUCCESS", "version": v, "cipher": info})
    else:
        print(f"  [-]   BLOCKED  {name}")
        results.append({"server": "VULNERABLE", "attack": name, "result": "BLOCKED"})

print(f"\n  Result: {vuln_ok}/{len(attacks)} attacks SUCCEEDED\n")

print("-" * 60)
print("  ATTACKING HARDENED SERVER (port 4434)")
print("-" * 60)
sec_ok = 0
for name, ver, cip in attacks:
    ok, v, info = try_connect(4434, ver, name, cip)
    if ok:
        sec_ok += 1
        print(f"  [!!!] UNEXPECTED SUCCESS → {name}")
        results.append({"server": "HARDENED", "attack": name, "result": "SUCCESS"})
    else:
        print(f"  [OK]  BLOCKED (protected) → {name}")
        results.append({"server": "HARDENED", "attack": name, "result": "BLOCKED"})

total     = len(attacks)
vuln_rate = vuln_ok / total * 100
sec_rate  = sec_ok  / total * 100

print(f"\n{'=' * 60}")
print(f"  Vulnerable server : {vuln_ok}/{total} = {vuln_rate:.0f}% attack success")
print(f"  Hardened server   : {sec_ok}/{total} = {sec_rate:.0f}% attack success")
print(f"  Security gain     : {vuln_rate - sec_rate:.0f}% reduction")
print(f"{'=' * 60}")

out = {
    "vulnerable_rate": round(vuln_rate),
    "secure_rate":     round(sec_rate),
    "improvement":     round(vuln_rate - sec_rate),
    "details":         results
}
with open(os.path.join(project_dir, "attack_results.json"), "w") as f:
    json.dump(out, f, indent=2)

print(f"\n[+] Results saved : attack_results.json")
print("[>] Next: python3 entropy_analysis.py")
