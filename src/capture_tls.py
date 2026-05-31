import argparse, os, sys, json, time, math, pwd, subprocess
from datetime import datetime

def get_project_dir():
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        return os.path.join(pwd.getpwnam(sudo_user).pw_dir, "tls_project")
    return os.path.join(os.path.expanduser("~"), "tls_project")

project_dir = get_project_dir()
os.makedirs(project_dir, exist_ok=True)

from scapy.all import sniff, IP, TCP, Raw, wrpcap

TLS_HANDSHAKE = 0x16
TLS_VERS = {
    0x0301:"TLS1.0",
    0x0302:"TLS1.1",
    0x0303:"TLS1.2",
    0x0304:"TLS1.3"
}

captured=[]
raw_packets=[]

def entropy(data):
    if not data: return 0
    freq=[0]*256
    for b in data: freq[b]+=1
    ent=0
    for f in freq:
        if f:
            p=f/len(data)
            ent-=p*math.log2(p)
    return round(ent,2)

def is_weak(ver):
    return 1 if ver < 0x0303 else 0   # ✅ FIX

def process(pkt):
    if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
        return

    sport=pkt[TCP].sport
    dport=pkt[TCP].dport

    if 4433 not in (sport,dport) and 4434 not in (sport,dport):
        return

    raw=bytes(pkt[Raw].load)

    if len(raw)<5:
        return

    ct=raw[0]
    ver=(raw[1]<<8)|raw[2]

    if ct!=TLS_HANDSHAKE:
        return

    ent=entropy(raw)

    weak=is_weak(ver)

    entry={
        "time":datetime.now().strftime("%H:%M:%S"),
        "src":pkt[IP].src if pkt.haslayer(IP) else "127.0.0.1",
        "sport":sport,
        "dport":dport,
        "version":TLS_VERS.get(ver,str(ver)),
        "weak":weak,
        "entropy":ent
    }

    captured.append(entry)
    raw_packets.append(pkt)

    print(f"[PKT] {entry['src']}:{sport} → {dport} "
          f"{entry['version']} ent={ent} weak={weak}")

def run(duration):
    print("\n=== TLS CAPTURE START ===\n")

    print("[*] Auto-running attack_demo...")

    proc=subprocess.Popen(
        [sys.executable, os.path.join(project_dir,"attack_demo.py")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    sniff(iface="lo", timeout=duration, prn=process, store=False)

    proc.terminate()

    print(f"\n[+] Packets: {len(captured)}")

    json_path=os.path.join(project_dir,"live_capture.json")
    with open(json_path,"w") as f:
        json.dump(captured,f,indent=2)

    print(f"[+] JSON saved")

    if raw_packets:
        pcap=os.path.join(project_dir,"tls_capture.pcap")
        wrpcap(pcap,raw_packets)
        print(f"[+] PCAP saved: {pcap}")
        print("\n👉 Open Wireshark and apply filter:")
        print("   tls")
    else:
        print("[!] No packets captured")

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--time",type=int,default=20)
    args=parser.parse_args()

    run(args.time)
