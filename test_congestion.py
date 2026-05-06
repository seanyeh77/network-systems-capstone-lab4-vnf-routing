#!/usr/bin/env python3
"""
test_congestion.py — Background loading & congestion-rerouting test.

Diamond topology:

        s2  (upper path)
       /  \\
    s1      s4
       \\  /
        s3  (lower path)

  h1, h2 ─ s1      s4 ─ h3, h4

Test plan
─────────
1. Start Mininet with 10 Mbit/s bandwidth caps on switch→switch links (TCLink).
2. Run pingall so ONOS discovers all hosts.
3. Start VNF routing — managing ONLY the h2→h4 pair.
4. Wait for VNF to install the initial h2→h4 flow rules; record which core
   switch (s2 or s3) it chose.
5. Install "background" flow rules for h1→h3 through the SAME core switch
   (different APP_ID, so the VNF will not clear them).
6. Launch an iperf3 flood: h1 → h3 at 20 Mbit/s (2× the link cap).
   This saturates the shared path, making the other core switch cheaper.
7. Wait for the VNF to log a [REROUTE] event for h2→h4.
8. Verify via ONOS flow rules that h2→h4 now uses the OTHER core switch.
9. PASS / FAIL verdict, then clean up everything.

Prerequisites
─────────────
  • ONOS running at 127.0.0.1:8181  (credentials: onos / rocks)
  • iperf3 installed  (sudo apt install iperf3)
  • Run with:  sudo python3 test_congestion.py
"""

import os
import subprocess
import sys
import threading
import time
from functools import partial

import requests
from requests.auth import HTTPBasicAuth

from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo

# ── tunables ─────────────────────────────────────────────────────────────────
BW_MBPS          = 10              # core link cap (Mbit/s)
FLOOD_MBPS       = BW_MBPS * 2    # flood rate — double the cap → guaranteed saturation
WAIT_STARTUP_S   = 8              # wait for switches to connect to ONOS
WAIT_INITIAL_S   = 25             # wait for VNF to install initial h2→h4 route
IPERF_DURATION_S = 90             # iperf3 flood duration
WAIT_REROUTE_S   = 45             # max wait for a [REROUTE] event after flood starts
BG_APP_ID        = "org.test.background"   # APP_ID for manually installed flows
VNF_APP_ID       = "org.vnf.leastload"

ONOS = "http://127.0.0.1:8181/onos/v1"
AUTH = HTTPBasicAuth("onos", "rocks")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

H1_MAC = "00:00:00:00:00:01"; H1_IP = "10.0.0.1"
H2_MAC = "00:00:00:00:00:02"; H2_IP = "10.0.0.2"
H3_MAC = "00:00:00:00:00:03"; H3_IP = "10.0.0.3"
H4_MAC = "00:00:00:00:00:04"; H4_IP = "10.0.0.4"


# ── topology ──────────────────────────────────────────────────────────────────
class DiamondTCTopo(Topo):
    """Diamond topology with TC bandwidth caps on switch→switch links."""

    def build(self):
        s1 = self.addSwitch("s1")
        s2 = self.addSwitch("s2")
        s3 = self.addSwitch("s3")
        s4 = self.addSwitch("s4")

        core = dict(bw=BW_MBPS, delay="1ms", use_htb=True)
        self.addLink(s1, s2, **core)
        self.addLink(s1, s3, **core)
        self.addLink(s2, s4, **core)
        self.addLink(s3, s4, **core)

        self.addHost("h1", ip=f"{H1_IP}/24", mac=H1_MAC)
        self.addHost("h2", ip=f"{H2_IP}/24", mac=H2_MAC)
        self.addHost("h3", ip=f"{H3_IP}/24", mac=H3_MAC)
        self.addHost("h4", ip=f"{H4_IP}/24", mac=H4_MAC)

        self.addLink("h1", "s1")
        self.addLink("h2", "s1")
        self.addLink("h3", "s4")
        self.addLink("h4", "s4")


# ── ONOS REST helpers ─────────────────────────────────────────────────────────
def onos_get(path):
    r = requests.get(f"{ONOS}/{path}", auth=AUTH, timeout=5)
    r.raise_for_status()
    return r.json()


def onos_post(path, payload, app_id):
    r = requests.post(
        f"{ONOS}/{path}", auth=AUTH, json=payload,
        params={"appId": app_id}, timeout=5,
    )
    if r.status_code >= 400:
        raise RuntimeError(f"POST {path} → {r.status_code}: {r.text}")


def onos_delete(path):
    requests.delete(f"{ONOS}/{path}", auth=AUTH, timeout=5)


def check_onos():
    try:
        onos_get("devices")
        return True
    except Exception:
        return False


def get_flows(app_id=VNF_APP_ID):
    try:
        return [f for f in onos_get("flows").get("flows", [])
                if f.get("appId") == app_id]
    except Exception:
        return []


def devices_for_pair(src_ip, dst_ip, app_id=VNF_APP_ID):
    """Return short switch names (e.g. {'1','2','4'}) that have a rule for src→dst."""
    result = set()
    for f in get_flows(app_id):
        criteria = f.get("selector", {}).get("criteria", [])
        src_ok = any(
            c.get("type") == "IPV4_SRC" and c.get("ip", "").startswith(src_ip)
            for c in criteria
        )
        dst_ok = any(
            c.get("type") == "IPV4_DST" and c.get("ip", "").startswith(dst_ip)
            for c in criteria
        )
        if src_ok and dst_ok:
            did = f.get("deviceId", "")
            short = did.split(":")[-1].lstrip("0") or "0"
            result.add(short)
    return result


# ── background flow installation ──────────────────────────────────────────────
def _install_flow(device_id, src_ip, dst_ip, out_port, app_id=BG_APP_ID):
    payload = {
        "priority": 35000,
        "timeout": 0,
        "isPermanent": True,
        "deviceId": device_id,
        "treatment": {"instructions": [{"type": "OUTPUT", "port": str(out_port)}]},
        "selector": {
            "criteria": [
                {"type": "ETH_TYPE", "ethType": "0x0800"},
                {"type": "IPV4_SRC", "ip": f"{src_ip}/32"},
                {"type": "IPV4_DST", "ip": f"{dst_ip}/32"},
            ]
        },
    }
    onos_post(f"flows/{device_id}", payload, app_id)


def install_path_flows(path, src_ip, dst_ip, link_ports, dst_host_port):
    """Install forward flow rules along a device-level path."""
    for i, dev in enumerate(path):
        out_port = (
            dst_host_port if i == len(path) - 1
            else link_ports[(dev, path[i + 1])]
        )
        _install_flow(dev, src_ip, dst_ip, out_port)


def clear_bg_flows():
    onos_delete(f"flows/application/{BG_APP_ID}")


# ── VNF subprocess ────────────────────────────────────────────────────────────
_reroute_event = threading.Event()
_vnf_output    = []


def _vnf_reader(proc):
    """Background thread: relay VNF stdout, watch for h2→h4 reroute events."""
    for raw in proc.stdout:
        line = raw.rstrip()
        _vnf_output.append(line)
        print(f"  [VNF] {line}", flush=True)
        if "[REROUTE]" in line and H2_MAC in line:
            _reroute_event.set()


def start_vnf_h2h4():
    """Start vnf_routing.main() in a subprocess, managing only the h2→h4 pair.

    Two patches are applied inside the subprocess:
    1. DEFAULT_LINK_BPS is set to the actual TCLink cap.
       OVS veth interfaces always report 10 Gbps to ONOS regardless of TC
       qdisc limits, so without this patch utilisation would appear <0.1%
       and the reroute threshold would never be crossed.
    2. get_port_speeds() is overridden to return the same cap for every port,
       bypassing ONOS portSpeed fields that would also be wrong.
    """
    # BW_MBPS * 1_000_000 written as an integer literal so the f-string is safe
    cap_bps = int(BW_MBPS * 1_000_000)
    snippet = f"""\
import sys
sys.path.insert(0, "{SCRIPT_DIR}")
import vnf_routing

# Patch link capacity to match the Mininet TCLink bandwidth cap ({BW_MBPS} Mbit/s).
_cap = {cap_bps}
vnf_routing.DEFAULT_LINK_BPS = _cap
_orig_speeds = vnf_routing.get_port_speeds
vnf_routing.get_port_speeds = lambda: {{k: _cap for k in _orig_speeds()}}

vnf_routing.main([("{H2_MAC}", "{H4_MAC}")])
"""
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", snippet],   # -u = unbuffered stdout
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    threading.Thread(target=_vnf_reader, args=(proc,), daemon=True).start()
    return proc


# ── helpers ───────────────────────────────────────────────────────────────────
def section(n, msg):
    print(f"\n{'─' * 62}")
    print(f"  Step {n}: {msg}")
    print(f"{'─' * 62}")


# ── main test ─────────────────────────────────────────────────────────────────
def run_test():
    passed     = False
    fail_reason = "unknown"

    print("=" * 62)
    print("  Congestion Rerouting Test — Diamond VNF Demo")
    print(f"  Core link cap: {BW_MBPS} Mbit/s   Flood: {FLOOD_MBPS} Mbit/s")
    print("=" * 62)

    if not check_onos():
        print("ERROR: Cannot reach ONOS at 127.0.0.1:8181. Is the controller up?")
        return False

    # ── Step 1: Start Mininet ─────────────────────────────────────────────────
    section(1, f"Starting Mininet (core links capped at {BW_MBPS} Mbit/s via TCLink)")
    setLogLevel("warning")
    OVS13 = partial(OVSSwitch, protocols="OpenFlow13", failMode="secure")
    net = Mininet(
        topo=DiamondTCTopo(),
        link=TCLink,
        switch=OVS13,
        controller=partial(RemoteController, ip="127.0.0.1", port=6653),
    )
    net.start()
    h1 = net.get("h1")
    h3 = net.get("h3")

    print(f"  Waiting {WAIT_STARTUP_S}s for switches to register with ONOS...")
    time.sleep(WAIT_STARTUP_S)

    # ── Step 2: Host discovery ────────────────────────────────────────────────
    section(2, "Running pingall so ONOS discovers all host MACs / IPs")
    net.pingAll(timeout="3")
    time.sleep(3)

    # ── Step 3: Start VNF ─────────────────────────────────────────────────────
    section(3, "Starting VNF routing (h2→h4 only)")
    vnf_proc = start_vnf_h2h4()
    print(f"  VNF PID = {vnf_proc.pid}")

    # ── Step 4: Wait for initial route ───────────────────────────────────────
    section(4, f"Waiting {WAIT_INITIAL_S}s for VNF to install the initial h2→h4 route")
    time.sleep(WAIT_INITIAL_S)

    d24    = devices_for_pair(H2_IP, H4_IP)
    core24 = d24 & {"2", "3"}
    print(f"  h2→h4 — all switches with rules : {sorted(d24)}")
    print(f"  h2→h4 — core switch (s2 or s3)  : {core24}")

    if not core24:
        print("  No flows yet — running pingall again and waiting 10 s...")
        net.pingAll(timeout="2")
        time.sleep(10)
        d24    = devices_for_pair(H2_IP, H4_IP)
        core24 = d24 & {"2", "3"}
        print(f"  h2→h4 — core switch (retry)     : {core24}")

    if not core24:
        print("  WARNING: VNF has not installed h2→h4 flows. Defaulting to s2.")
        core24 = {"2"}

    initial_core = next(iter(core24))
    other_core   = "3" if initial_core == "2" else "2"
    print(f"\n  Initial core switch for h2→h4: s{initial_core}")
    print(f"  Expected reroute target       : s{other_core}")

    # ── Step 5: Install background flows for h1→h3 via the same core switch ──
    section(
        5,
        f"Installing h1→h3 background flows via s{initial_core}  (APP: {BG_APP_ID})",
    )
    bg_ok = False
    try:
        sys.path.insert(0, SCRIPT_DIR)
        import vnf_routing as _vnf
        import networkx as nx

        G, link_ports, host_loc, host_ip = _vnf.build_graph()

        s1_dev, _  = host_loc[H1_MAC]
        s4_dev, h3_port = host_loc[H3_MAC]
        _,      h1_port = host_loc[H1_MAC]

        # The target suffix for the chosen core switch, e.g. '2' → '...0002'
        target_sfx = initial_core.zfill(16)

        # Find the path that goes through the chosen core switch
        chosen_path = None
        for p in nx.all_simple_paths(G, s1_dev, s4_dev):
            if any(dev.endswith(target_sfx) for dev in p[1:-1]):
                chosen_path = p
                break

        if chosen_path is None:
            # Fallback: shortest path (may not match, but worth trying)
            chosen_path = nx.shortest_path(G, s1_dev, s4_dev, weight="weight")
            print(f"  WARN: Could not find s{initial_core} path, using shortest path.")

        path_str = " → ".join(_vnf._short_dev(d) for d in chosen_path)
        print(f"  Background path (h1→h3): {path_str}")

        # Forward: h1 → h3 via chosen_path
        install_path_flows(chosen_path, H1_IP, H3_IP, link_ports, h3_port)
        # Reverse: h3 → h1 so iperf reply packets can return
        install_path_flows(list(reversed(chosen_path)), H3_IP, H1_IP, link_ports, h1_port)
        print("  Background flows installed (forward + reverse).")
        bg_ok = True
    except Exception as exc:
        print(f"  ERROR: {exc}")
        fail_reason = f"Background flow installation failed: {exc}"

    # ── Step 6: iperf3 flood ──────────────────────────────────────────────────
    section(6, f"Launching iperf3 flood: h1 → h3  @ {FLOOD_MBPS} Mbit/s")
    h3_server = h3.popen(
        "iperf3 -s -p 5201",
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1)
    h1_client = h1.popen(
        f"iperf3 -c {H3_IP} -p 5201 -b {FLOOD_MBPS}M -t {IPERF_DURATION_S}",
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    print(f"  iperf3 client running (PID {h1_client.pid}).")
    if not bg_ok:
        print("  NOTE: Background flows not installed; iperf traffic may not flow.")

    # ── Step 7: Wait for reroute ──────────────────────────────────────────────
    section(7, f"Monitoring VNF output for [REROUTE] h2→h4 (up to {WAIT_REROUTE_S}s)")
    _reroute_event.wait(timeout=WAIT_REROUTE_S)

    if not _reroute_event.is_set():
        fail_reason = (
            f"No [REROUTE] event for h2→h4 observed within {WAIT_REROUTE_S}s"
        )
        print(f"  {fail_reason}")
    else:
        print("  [REROUTE] event detected! Waiting 5s for flow rules to settle...")
        time.sleep(5)

        # ── Step 8: Verify new path ───────────────────────────────────────────
        section(8, "Verifying new h2→h4 route via ONOS flow rules")
        d24_new    = devices_for_pair(H2_IP, H4_IP)
        core24_new = d24_new & {"2", "3"}
        print(f"  h2→h4 — all switches (new)         : {sorted(d24_new)}")
        print(f"  h2→h4 — core switch  (new)         : {core24_new}")
        print(f"  h2→h4 — core switch  (before flood): {core24}")

        if other_core in core24_new:
            passed = True
        elif core24_new and core24_new != {initial_core}:
            passed = True
            print(f"  Path changed (not necessarily to s{other_core}, but different).")
        else:
            fail_reason = (
                f"h2→h4 still uses s{initial_core} after the [REROUTE] log line."
            )

    # ── Cleanup ────────────────────────────────────────────────────────────────
    print(f"\n{'─' * 62}")
    print("  Cleanup")
    print(f"{'─' * 62}")
    print("  Stopping iperf3 client / server...")
    h1_client.terminate()
    h3_server.terminate()
    print("  Stopping VNF process...")
    vnf_proc.terminate()
    vnf_proc.wait(timeout=5)
    print("  Clearing background flows from ONOS...")
    clear_bg_flows()
    print("  Stopping Mininet...")
    net.stop()

    # ── Verdict ────────────────────────────────────────────────────────────────
    print()
    print("=" * 62)
    if passed:
        print("  RESULT: PASS ✓")
        print(f"  h2→h4 was rerouted from core s{initial_core} → core s{other_core}.")
        print("  VNF correctly detected congestion on the shortest path and")
        print("  automatically diverted traffic to the uncongested path.")
    else:
        print("  RESULT: FAIL ✗")
        print(f"  Reason: {fail_reason}")
    print("=" * 62)
    return passed


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("ERROR: Must be run as root (Mininet requires sudo).")
        print("       sudo python3 test_congestion.py")
        sys.exit(1)

    if subprocess.run(["which", "iperf3"], capture_output=True).returncode != 0:
        print("ERROR: iperf3 not found.  sudo apt install iperf3")
        sys.exit(1)

    ok = run_test()
    sys.exit(0 if ok else 1)
