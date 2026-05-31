"""
Dashboard mein Wireshark section ko proper status panel se replace karo
Run: python3 dashboard_patch.py
"""
import os, json

project_dir = os.path.expanduser("~/tls_project")
dash = os.path.join(project_dir, "dashboard.py")

with open(dash, "r") as f:
    code = f.read()

OLD = '''    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title"><div class="panel-title-dot ptd-green"></div>Packet Capture — Wireshark</div>
        <div class="panel-meta">Real network proof</div>
      </div>
      <div class="panel-body">
        <div class="ws-banner">
          <div class="ws-icon">🦈</div>
          <div class="ws-body">
            <div class="ws-title">Real TLS Handshake Capture</div>
            <div class="ws-detail">Capture live packets during attack simulation for real network proof</div>
          </div>
        </div>
        <div style="font-size:.8rem;color:var(--tx1);margin-bottom:10px;font-weight:500">Step 1 — Start capture (new terminal):</div>
        <code class="ws-cmd">sudo python3 ~/tls_project/capture_tls.py --time 60</code>
        <div style="font-size:.8rem;color:var(--tx1);margin:10px 0;font-weight:500">Step 2 — Open PCAP in Wireshark:</div>
        <code class="ws-cmd">wireshark ~/tls_project/tls_capture.pcap</code>
        <div style="font-size:.8rem;color:var(--tx1);margin:10px 0;font-weight:500">Step 3 — Filter in Wireshark:</div>
        <code class="ws-cmd">tls.handshake.type == 1</code>
        <div id="pcap-status" style="margin-top:12px;font-family:var(--font-mono);font-size:.72rem;color:var(--tx1)">PCAP file: checking...</div>
      </div>
    </div>'''

NEW = '''    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title"><div class="panel-title-dot ptd-green"></div>Network Capture Status</div>
        <div class="panel-meta" id="pcap-meta">Live</div>
      </div>
      <div class="panel-body" style="padding:14px 18px">

        <!-- PCAP Status Card -->
        <div id="pcap-card" style="background:var(--bg2);border:1px solid var(--b1);border-radius:8px;padding:14px 16px;margin-bottom:12px">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px">
            <div style="display:flex;align-items:center;gap:8px">
              <span style="font-size:18px">🦈</span>
              <div>
                <div style="font-size:.82rem;font-weight:600;color:var(--tx0)">tls_capture.pcap</div>
                <div style="font-family:var(--font-mono);font-size:.68rem;color:var(--tx1)" id="pcap-path">~/tls_project/tls_capture.pcap</div>
              </div>
            </div>
            <div id="pcap-badge" style="padding:3px 10px;border-radius:10px;font-size:.7rem;font-weight:600;background:rgba(16,185,129,.15);color:var(--gr2)">READY</div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px">
            <div style="text-align:center;background:var(--bg0);border-radius:6px;padding:8px">
              <div style="font-family:var(--font-mono);font-size:1rem;font-weight:700;color:var(--ac2)" id="pcap-pkts">—</div>
              <div style="font-size:.62rem;color:var(--tx1);text-transform:uppercase;letter-spacing:.8px">Packets</div>
            </div>
            <div style="text-align:center;background:var(--bg0);border-radius:6px;padding:8px">
              <div style="font-family:var(--font-mono);font-size:1rem;font-weight:700;color:var(--rd2)" id="pcap-weak">—</div>
              <div style="font-size:.62rem;color:var(--tx1);text-transform:uppercase;letter-spacing:.8px">Weak TLS</div>
            </div>
            <div style="text-align:center;background:var(--bg0);border-radius:6px;padding:8px">
              <div style="font-family:var(--font-mono);font-size:1rem;font-weight:700;color:var(--or2)" id="pcap-time">—</div>
              <div style="font-size:.62rem;color:var(--tx1);text-transform:uppercase;letter-spacing:.8px">Captured</div>
            </div>
          </div>
        </div>

        <!-- Wireshark Filter Info -->
        <div style="margin-bottom:8px">
          <div style="font-size:.72rem;font-weight:600;color:var(--tx1);margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px">Wireshark Display Filters</div>
          <div style="display:flex;flex-direction:column;gap:5px">
            <div style="display:flex;align-items:center;justify-content:space-between;background:var(--bg2);border:1px solid var(--b1);border-radius:5px;padding:7px 12px">
              <code style="font-family:var(--font-mono);font-size:.72rem;color:var(--cy2)">tls</code>
              <span style="font-size:.65rem;color:var(--tx1)">All TLS traffic</span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;background:var(--bg2);border:1px solid var(--b1);border-radius:5px;padding:7px 12px">
              <code style="font-family:var(--font-mono);font-size:.72rem;color:var(--cy2)">tls.handshake.type == 1</code>
              <span style="font-size:.65rem;color:var(--tx1)">ClientHello only</span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;background:var(--bg2);border:1px solid var(--b1);border-radius:5px;padding:7px 12px">
              <code style="font-family:var(--font-mono);font-size:.72rem;color:var(--rd2)">tls.record.version &lt; 0x0303</code>
              <span style="font-size:.65rem;color:var(--tx1)">Weak versions</span>
            </div>
          </div>
        </div>

        <!-- Live Capture Entries -->
        <div id="live-cap-section" style="display:none">
          <div style="font-size:.72rem;font-weight:600;color:var(--tx1);margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px">Recent Captured Packets</div>
          <div id="live-cap-list" style="max-height:120px;overflow-y:auto;display:flex;flex-direction:column;gap:4px"></div>
        </div>
      </div>
    </div>'''

if OLD in code:
    code = code.replace(OLD, NEW)
    with open(dash, "w") as f:
        f.write(code)
    print("[+] Dashboard Wireshark panel replaced with SOC status panel")
else:
    print("[!] Pattern not found — dashboard may already be patched or different version")
    print("[!] Manually check dashboard.py")
