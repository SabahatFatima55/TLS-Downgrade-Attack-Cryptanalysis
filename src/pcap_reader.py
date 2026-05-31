import os, json
from datetime import datetime

def get_pcap_status(project_dir):
    pcap_path = os.path.join(project_dir, "tls_capture.pcap")
    json_path = os.path.join(project_dir, "live_capture.json")
    status = {
        "pcap_exists": False, "pcap_size_kb": 0,
        "packets": 0, "weak_tls": 0,
        "captured_at": None, "recent": []
    }
    if os.path.exists(pcap_path):
        status["pcap_exists"] = True
        status["pcap_size_kb"] = round(os.path.getsize(pcap_path)/1024, 1)
        mtime = os.path.getmtime(pcap_path)
        status["captured_at"] = datetime.fromtimestamp(mtime).strftime("%H:%M:%S")
    if os.path.exists(json_path):
        try:
            data = json.load(open(json_path))
            status["packets"] = len(data)
            status["weak_tls"] = sum(1 for r in data if r.get("is_weak_version"))
            status["recent"] = data[-5:][::-1]
        except:
            pass
    return status
