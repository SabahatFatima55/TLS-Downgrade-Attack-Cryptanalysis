import os, subprocess, sys, datetime

project_dir = os.path.expanduser("~/tls_project")
os.makedirs(project_dir, exist_ok=True)

cert_path = os.path.join(project_dir, "server.crt")
key_path  = os.path.join(project_dir, "server.key")

print("=" * 55)
print("  TLS PROJECT SETUP")
print("=" * 55)

if not os.path.exists(cert_path):
    print("[*] Generating SSL certificate via openssl...")
    result = subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key_path, "-out", cert_path,
        "-days", "365", "-nodes",
        "-subj", "/C=PK/ST=Punjab/L=Lahore/O=AIOU/OU=BSE/CN=localhost"
    ], capture_output=True)
    if result.returncode == 0:
        print("[+] SSL Certificate created successfully")
    else:
        print("[!] openssl failed:", result.stderr.decode())
        sys.exit(1)
else:
    print("[+] Certificate already exists")

libs = ["flask", "pandas", "numpy", "scikit-learn",
        "matplotlib", "seaborn", "joblib"]
print("\n[*] Installing required libraries...")
for lib in libs:
    r = subprocess.run(
        [sys.executable, "-m", "pip", "install", lib,
         "--break-system-packages", "-q"],
        capture_output=True
    )
    print(f"  [+] {lib}")

print("\n[+] SETUP COMPLETE!")
print("[>] Next: python3 generate_dataset.py")
