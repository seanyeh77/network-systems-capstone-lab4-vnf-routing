"""
SDN Metrics Exporter — Prometheus exporter for the ONOS/diamond VNF demo.

Polls ONOS REST API every POLL_INTERVAL seconds and exposes five metric groups
on http://0.0.0.0:9100/metrics for Prometheus to scrape:

  ① sdn_flow_throughput_bps{src_ip, dst_ip}
  ② sdn_link_utilization_ratio{src_device, dst_device, src_port}
     sdn_link_bps / sdn_link_capacity_bps  (same labels)
  ③ sdn_flow_loss_rate{src_ip, dst_ip}
  ④ sdn_busiest_switch_utilization{device}
     sdn_busiest_port_utilization{device, port}
  ⑤ sdn_busy_flow{src_ip, dst_ip, path, busy_device, busy_port}  (value=1)

Run:
  pip install prometheus-client requests
  python metrics_exporter.py
"""

import time
from collections import defaultdict

import requests
from requests.auth import HTTPBasicAuth
from prometheus_client import start_http_server, Gauge

ONOS            = "http://127.0.0.1:8181/onos/v1"
AUTH            = HTTPBasicAuth("onos", "rocks")
POLL_INTERVAL   = 2.0
EXPORTER_PORT   = 9100
DEFAULT_LINK_BPS = 10e9   # bits/s fallback when ONOS doesn't report port speed


# ── Prometheus metric definitions ──────────────────────────────────────────────

g_flow_bps = Gauge(
    'sdn_flow_throughput_bps',
    'Flow throughput in bits per second for each S-D pair',
    ['src_ip', 'dst_ip'],
)
g_link_util = Gauge(
    'sdn_link_utilization_ratio',
    'Link utilization fraction (0–1)',
    ['src_device', 'dst_device', 'src_port'],
)
g_link_bps = Gauge(
    'sdn_link_bps',
    'Link current traffic in bits per second',
    ['src_device', 'dst_device', 'src_port'],
)
g_link_cap = Gauge(
    'sdn_link_capacity_bps',
    'Link capacity in bits per second',
    ['src_device', 'dst_device', 'src_port'],
)
g_loss = Gauge(
    'sdn_flow_loss_rate',
    'Packet loss rate for each S-D pair (0–1)',
    ['src_ip', 'dst_ip'],
)
g_busy_sw = Gauge(
    'sdn_busiest_switch_utilization',
    'Highest port utilization on each switch (0–1)',
    ['device'],
)
g_busy_port = Gauge(
    'sdn_busiest_port_utilization',
    'Per-port utilization (0–1)',
    ['device', 'port'],
)
g_busy_flow = Gauge(
    'sdn_busy_flow',
    '1 if S-D flow traverses the busiest switch/port',
    ['src_ip', 'dst_ip', 'path', 'busy_device', 'busy_port'],
)


# ── ONOS REST helpers ──────────────────────────────────────────────────────────

def _get(path):
    r = requests.get(f"{ONOS}/{path}", auth=AUTH, timeout=5)
    r.raise_for_status()
    return r.json()


def _short(dev_id: str) -> str:
    """'of:0000000000000002' → 's2'"""
    suffix = dev_id.split(":")[-1].lstrip("0") or "0"
    return f"s{suffix}"


def _extract_ip(criteria, field_type: str):
    for c in criteria:
        if c.get("type") == field_type:
            return c.get("ip", "").split("/")[0]
    return None


# ── Persistent state for rate calculations ─────────────────────────────────────

_prev_bytes: dict      = {}   # flow_rule_id → (bytes, timestamp)
_prev_port_counters: dict = {}  # (dev, port) -> (packetsSent, packetsTxDropped)
_active_busy_flows: set = set()  # label tuples currently published as =1
_active_flow_pairs: set = set()  # (src_ip, dst_ip) pairs currently published


# ── ONOS data fetchers ─────────────────────────────────────────────────────────

def _fetch_port_stats() -> tuple[dict, bool]:
    """Return {(dev, port_str): stat_dict} and whether stats are delta values."""
    for path in ("statistics/delta/ports", "statistics/ports"):
        try:
            resp  = _get(path)
            items = resp.get("statistics") or resp.get("ports") or []
            out   = {}
            for ds in items:
                for p in ds.get("ports", []):
                    out[(ds["device"], str(p["port"]))] = p
            if out:
                return out, path == "statistics/delta/ports"
        except Exception:
            continue
    return {}, False


def _fetch_port_speeds() -> dict:
    """Return {(dev, port_str): capacity_bps}."""
    out = {}
    try:
        for d in _get("devices")["devices"]:
            try:
                for p in _get(f"devices/{d['id']}/ports")["ports"]:
                    spd = p.get("portSpeed") or 0
                    out[(d["id"], str(p["port"]))] = (
                        spd * 1e6 if spd > 0 else DEFAULT_LINK_BPS
                    )
            except Exception:
                continue
    except Exception:
        pass
    return out


def _fetch_links() -> list:
    try:
        return _get("links")["links"]
    except Exception:
        return []


def _fetch_flows() -> list:
    try:
        return _get("flows")["flows"]
    except Exception:
        return []


# ── Path reconstruction ────────────────────────────────────────────────────────

def _reconstruct_path(flow_rules: list, link_map: dict) -> list:
    """
    Given all flow rules for one S-D pair, return an ordered list of switch
    short names (e.g. ['s1', 's2', 's4']).
    link_map: (src_dev, src_port_str) -> dst_dev
    """
    # For each switch, note its outgoing port and where it leads
    dev_next: dict = {}   # dev -> (out_port, next_dev)  if next is a switch
    dev_egress: dict = {} # dev -> out_port               if next is a host

    for f in flow_rules:
        dev = f.get("deviceId", "")
        for instr in f.get("treatment", {}).get("instructions", []):
            if instr.get("type") != "OUTPUT":
                continue
            port = str(instr.get("port", ""))
            nxt  = link_map.get((dev, port))
            if nxt:
                dev_next[dev] = (port, nxt)
            else:
                dev_egress[dev] = port

    all_devs  = set(dev_next) | set(dev_egress)
    next_hops = {v[1] for v in dev_next.values()}
    starts    = all_devs - next_hops

    if not starts:
        return [_short(d) for d in sorted(all_devs)]

    cur, path, visited = next(iter(starts)), [], set()
    while cur and cur not in visited:
        path.append(_short(cur))
        visited.add(cur)
        nxt = dev_next.get(cur)
        cur = nxt[1] if nxt else None
    return path


# ── Main collection tick ───────────────────────────────────────────────────────

def collect():
    global _active_busy_flows, _active_flow_pairs, _prev_port_counters

    now                    = time.time()
    port_stats, port_stats_are_delta = _fetch_port_stats()
    port_speeds            = _fetch_port_speeds()
    links                  = _fetch_links()
    flows                  = _fetch_flows()

    # link_map: (src_dev, src_port) -> dst_dev
    link_map = {
        (lnk["src"]["device"], str(lnk["src"]["port"])): lnk["dst"]["device"]
        for lnk in links
    }

    # ── ② Link utilization ────────────────────────────────────────────────────
    port_util: dict = {}   # (dev, port) -> util_ratio

    for lnk in links:
        s_dev  = lnk["src"]["device"]
        s_port = str(lnk["src"]["port"])
        d_dev  = lnk["dst"]["device"]

        ps   = port_stats.get((s_dev, s_port), {})
        cap  = port_speeds.get((s_dev, s_port), DEFAULT_LINK_BPS)
        dur  = max(ps.get("durationSec", 1), 1)
        bps  = (ps.get("bytesSent", 0) + ps.get("bytesReceived", 0)) * 8 / dur
        util = min(bps / cap, 1.0) if cap > 0 else 0.0

        sd, dd = _short(s_dev), _short(d_dev)
        g_link_util.labels(src_device=sd, dst_device=dd, src_port=s_port).set(util)
        g_link_bps.labels( src_device=sd, dst_device=dd, src_port=s_port).set(bps)
        g_link_cap.labels( src_device=sd, dst_device=dd, src_port=s_port).set(cap)
        port_util[(s_dev, s_port)] = util

    # Also measure host-facing ports for busiest-switch scoring
    for (dev, port), ps in port_stats.items():
        if (dev, port) not in port_util:
            cap  = port_speeds.get((dev, port), DEFAULT_LINK_BPS)
            dur  = max(ps.get("durationSec", 1), 1)
            bps  = (ps.get("bytesSent", 0) + ps.get("bytesReceived", 0)) * 8 / dur
            port_util[(dev, port)] = min(bps / cap, 1.0) if cap > 0 else 0.0

    # Publish per-port utilization (used by Grafana busiest-port panel)
    for (dev, port), util in port_util.items():
        g_busy_port.labels(device=_short(dev), port=port).set(util)

    # ── ④ Busiest switch & port ───────────────────────────────────────────────
    busy_dev = busy_port_str = None

    if port_util:
        busy_dev, busy_port_str = max(port_util, key=port_util.get)

        sw_max: dict = defaultdict(float)
        for (dev, _), util in port_util.items():
            sw_max[dev] = max(sw_max[dev], util)
        for dev, util in sw_max.items():
            g_busy_sw.labels(device=_short(dev)).set(util)

    # ── Group flow rules by S-D pair ──────────────────────────────────────────
    pair_flows: dict = defaultdict(list)
    for f in flows:
        crit   = f.get("selector", {}).get("criteria", [])
        src_ip = _extract_ip(crit, "IPV4_SRC")
        dst_ip = _extract_ip(crit, "IPV4_DST")
        if src_ip and dst_ip:
            pair_flows[(src_ip, dst_ip)].append(f)

    new_busy: set = set()

    active_flow_pairs = set()
    for (src_ip, dst_ip), pf in pair_flows.items():

        # ── ① Flow throughput ─────────────────────────────────────────────────
        # Use the rule with the most bytes (likely the ingress switch).
        rep       = max(pf, key=lambda f: f.get("bytes", 0))
        rep_id    = rep.get("id", "")
        cur_bytes = rep.get("bytes", 0)

        prev = _prev_bytes.get(rep_id)
        if prev and cur_bytes >= prev[0]:
            bps = (cur_bytes - prev[0]) * 8 / max(now - prev[1], 1e-9)
        else:
            bps = 0.0
        _prev_bytes[rep_id] = (cur_bytes, now)
        g_flow_bps.labels(src_ip=src_ip, dst_ip=dst_ip).set(bps)

        # Track active flow pairs so stale metrics can be removed.
        active_flow_pairs.add((src_ip, dst_ip))

        # ── ③ Flow loss rate ──────────────────────────────────────────────────
        # Compare byte deltas across all rules for this pair.
        # Ingress rule (first switch) sees the most bytes in the interval;
        # egress sees the least if packets were dropped mid-path.
        byte_deltas = []
        for f in pf:
            fid = f.get("id", "")
            cur_bytes = f.get("bytes", 0)
            prev = _prev_bytes.get(fid)
            if prev and cur_bytes >= prev[0]:
                byte_deltas.append(cur_bytes - prev[0])
            else:
                byte_deltas.append(0)
            _prev_bytes[fid] = (cur_bytes, now)

        if len(byte_deltas) >= 2 and max(byte_deltas) > 0:
            loss = max(0.0, 1.0 - min(byte_deltas) / max(byte_deltas))
        else:
            # Fallback: port TX-drop rate over the flow's egress ports.
            # Use delta counts when available; otherwise derive from cumulative counters.
            dropped = sent = 0
            for f in pf:
                dev = f.get("deviceId", "")
                for instr in f.get("treatment", {}).get("instructions", []):
                    if instr.get("type") == "OUTPUT":
                        port = str(instr.get("port", ""))
                        ps   = port_stats.get((dev, port), {})
                        cur_sent = ps.get("packetsSent", 0)
                        cur_dropped = ps.get("packetsTxDropped", 0)

                        if port_stats_are_delta:
                            delta_sent = cur_sent
                            delta_dropped = cur_dropped
                        else:
                            prev_sent, prev_dropped = _prev_port_counters.get(
                                (dev, port), (0, 0)
                            )
                            delta_sent = max(cur_sent - prev_sent, 0)
                            delta_dropped = max(cur_dropped - prev_dropped, 0)

                        sent += delta_sent
                        dropped += delta_dropped
            loss = dropped / (sent + dropped) if sent + dropped > 0 else 0.0
        g_loss.labels(src_ip=src_ip, dst_ip=dst_ip).set(loss)

        # Reconstruct installed path for label display
        path_list = _reconstruct_path(pf, link_map)
        path_str  = " -> ".join(path_list) if path_list else "?"

        # ── ⑤ Flows through busiest switch & port ─────────────────────────────
        if busy_dev:
            on_busy = any(
                f.get("deviceId") == busy_dev and any(
                    instr.get("type") == "OUTPUT" and
                    str(instr.get("port", "")) == busy_port_str
                    for instr in f.get("treatment", {}).get("instructions", [])
                )
                for f in pf
            )
            # Also include if flow simply traverses the busiest switch
            if not on_busy:
                on_busy = any(f.get("deviceId") == busy_dev for f in pf)

            if on_busy:
                lbl = (src_ip, dst_ip, path_str,
                       _short(busy_dev), busy_port_str or "")
                g_busy_flow.labels(
                    src_ip=src_ip, dst_ip=dst_ip, path=path_str,
                    busy_device=_short(busy_dev),
                    busy_port=busy_port_str or "",
                ).set(1)
                new_busy.add(lbl)

    _prev_port_counters = {
        port: (
            ps.get("packetsSent", 0),
            ps.get("packetsTxDropped", 0),
        )
        for port, ps in port_stats.items()
    }

    # Remove stale flow-pair labels from throughput/loss metrics.
    for lbl in _active_flow_pairs - active_flow_pairs:
        try:
            g_flow_bps.remove(*lbl)
            g_loss.remove(*lbl)
        except Exception:
            pass
    _active_flow_pairs = active_flow_pairs

    # Remove stale sdn_busy_flow label combinations
    for lbl in _active_busy_flows - new_busy:
        try:
            g_busy_flow.remove(*lbl)
        except Exception:
            pass
    _active_busy_flows = new_busy


# ── Entry point ────────────────────────────────────────────────────────────────

def collect_loop():
    while True:
        try:
            collect()
        except requests.exceptions.ConnectionError:
            print("[exporter] cannot reach ONOS — retrying...")
        except Exception as exc:
            print(f"[exporter] {type(exc).__name__}: {exc}")
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    print(f"[exporter] SDN metrics exporter starting on :{EXPORTER_PORT}")
    start_http_server(EXPORTER_PORT)
    collect_loop()
