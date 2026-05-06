"""
Least-load routing VNF  (merged with topology viewer).

Workflow (every POLL_INTERVAL seconds):
  1. Pull devices/links/hosts/port-stats from ONOS northbound API.
  2. Build a directed graph; weight each edge by 1/(1 - utilization).
  3. For each (src_host, dst_host) pair, compute Dijkstra shortest path.
  4. If new path differs significantly from the currently installed one,
     withdraw old flow rules and install new ones (forward + reverse).

Output policy — only print when something actually changes:
  • Topology change  (device/link/host added or removed) → print full topology
  • [NEW]    first route installed for a pair
  • [REROUTE] path changed → print new route + current link utilization
  • [warn] / [err] for transient issues

Algorithm one-liner:
  Dijkstra on a graph where edge weight = 1 / (1 - link_utilization).
  Saturated links blow up the cost super-linearly, so the path planner
  naturally avoids them.
"""

import requests
import time
import networkx as nx
from requests.auth import HTTPBasicAuth

# ----- config -----
ONOS = "http://127.0.0.1:8181/onos/v1"
AUTH = HTTPBasicAuth("onos", "rocks")
APP_ID = "org.vnf.leastload"
PRIORITY = 40000
POLL_INTERVAL = 2.0
REROUTE_THRESHOLD = 0.85
DEFAULT_LINK_BPS = 10e9


# ----- ONOS REST helpers -----

def _get(path):
    """
    Perform a GET request to the ONOS REST API.

    Args:
        path (str): The API endpoint path relative to the ONOS base URL.

    Returns:
        dict: The JSON response from the API.

    Raises:
        requests.HTTPError: If the request fails.
    """
    r = requests.get(f"{ONOS}/{path}", auth=AUTH, timeout=5)
    r.raise_for_status()
    return r.json()

def _post(path, payload, params=None):
    """
    Perform a POST request to the ONOS REST API.

    Args:
        path (str): The API endpoint path relative to the ONOS base URL.
        payload (dict): The JSON payload to send.
        params (dict, optional): Query parameters for the request.

    Returns:
        dict: The JSON response from the API, if any.

    Raises:
        RuntimeError: If the request fails with a 4xx or 5xx status code.
    """
    r = requests.post(f"{ONOS}/{path}", auth=AUTH, json=payload,
                      params=params, timeout=5)
    if r.status_code >= 400:
        raise RuntimeError(f"POST {path} -> {r.status_code}: {r.text}")
    return r.json() if r.text else {}

def _delete(path):
    """
    Perform a DELETE request to the ONOS REST API.

    Args:
        path (str): The API endpoint path relative to the ONOS base URL.

    Note:
        Prints a warning if the deletion fails with a non-404 status code.
    """
    r = requests.delete(f"{ONOS}/{path}", auth=AUTH, timeout=5)
    if r.status_code >= 400 and r.status_code != 404:
        print(f"[warn] DELETE {path} -> {r.status_code}: {r.text}")


# ----- topology snapshot -----

def get_port_loads():
    """
    Retrieve port load statistics from ONOS.

    Returns:
        dict: A dictionary mapping (deviceId, portStr) to bits-per-second load.
              Prefers delta statistics if available, falls back to cumulative.
    """
    for path in ("statistics/delta/ports", "statistics/ports"):
        try:
            response = _get(path)
            stats = response.get("statistics") or response.get("ports") or []
            out = {}
            for dev in stats:
                for p in dev.get("ports", []):
                    duration = max(p.get("durationSec", 1), 1)
                    bps = (p.get("bytesSent", 0) + p.get("bytesReceived", 0)) * 8 / duration
                    out[(dev["device"], str(p["port"]))] = bps
            if out:
                return out
            if path == "statistics/delta/ports":
                continue   # silently fall back; empty = no devices yet
            return out
        except requests.exceptions.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 500:
                print(f"[warn] ONOS {path} returned 500; trying fallback")
                continue
            raise
    print("[warn] no port load statistics available; using zero load for all links")
    return {}


def get_port_speeds():
    """
    Retrieve port speed capacities from ONOS.

    Returns:
        dict: A dictionary mapping (deviceId, portStr) to bits-per-second capacity.
              Uses DEFAULT_LINK_BPS if speed is not reported.
    """
    out = {}
    for d in _get("devices")["devices"]:
        try:
            for p in _get(f"devices/{d['id']}/ports")["ports"]:
                spd_mbps = p.get("portSpeed") or 0
                bps = spd_mbps * 1e6 if spd_mbps > 0 else DEFAULT_LINK_BPS
                out[(d["id"], str(p["port"]))] = bps
        except Exception:
            continue
    return out

def build_graph():
    """
    Build a directed graph representing the network topology.

    Returns:
        tuple: (G, link_ports, host_loc, host_ip)
            - G (nx.DiGraph): The graph with nodes as devices and edges weighted by utilization.
            - link_ports (dict): Maps (src_device, dst_device) to src_port.
            - host_loc (dict): Maps host MAC to (device, port).
            - host_ip (dict): Maps host MAC to IP address.
    """
    devices = _get("devices")["devices"] # 
    links   = _get("links")["links"]
    hosts   = _get("hosts")["hosts"]
    loads   = get_port_loads()
    speeds  = get_port_speeds()

    G = nx.DiGraph()
    for d in devices:
        if d.get("available"):
            G.add_node(d["id"])

    link_ports = {}
    for l in links:
        s_dev, s_port = l["src"]["device"], str(l["src"]["port"])
        d_dev = l["dst"]["device"]
        if s_dev not in G or d_dev not in G:
            continue
        bps  = loads.get((s_dev, s_port), 0)
        cap  = speeds.get((s_dev, s_port), DEFAULT_LINK_BPS)
        util = min(bps / cap, 0.99) if cap > 0 else 0.0
        weight = 1.0 / (1.0 - util)
        G.add_edge(s_dev, d_dev, weight=weight, util=util, src_port=s_port)
        link_ports[(s_dev, d_dev)] = s_port

    host_loc, host_ip = {}, {}
    for h in hosts:
        if h.get("locations") and h.get("ipAddresses"):
            loc = h["locations"][0]
            host_loc[h["mac"]] = (loc["elementId"], str(loc["port"]))
            host_ip[h["mac"]]  = h["ipAddresses"][0]

    return G, link_ports, host_loc, host_ip


def path_cost(G, path):
    """
    Calculate the total cost of a path in the graph.

    Args:
        G (nx.DiGraph): The network graph.
        path (list): List of device IDs representing the path.

    Returns:
        float: The sum of edge weights along the path.
    """
    return sum(G[u][v]["weight"] for u, v in zip(path, path[1:]))


# ----- flow rule install / delete -----

def install_flow(device_id, src_ip, dst_ip, out_port):
    """
    Install a single flow rule on a device.

    Args:
        device_id (str): The device ID where the flow is installed.
        src_ip (str): Source IP address.
        dst_ip (str): Destination IP address.
        out_port (str): Output port for the flow.

    Returns:
        str or None: The flow ID if installation succeeds, None otherwise.
    """
    payload = {
        "priority": PRIORITY,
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
    result = _post(f"flows/{device_id}", payload, params={"appId": APP_ID})
    flows = result.get("flows", [])
    return flows[0]["id"] if flows else None


def install_path(path, src_ip, dst_ip, link_ports, dst_host_port):
    """
    Install flow rules along a path for one direction.

    Args:
        path (list): List of device IDs representing the path.
        src_ip (str): Source IP address.
        dst_ip (str): Destination IP address.
        link_ports (dict): Maps (src_device, dst_device) to src_port.
        dst_host_port (str): Output port to the destination host.

    Returns:
        list: List of (device_id, flow_id) tuples for installed flows.
    """
    ids = []
    for i, dev in enumerate(path):
        out_port = dst_host_port if i == len(path) - 1 else link_ports[(dev, path[i + 1])]
        fid = install_flow(dev, src_ip, dst_ip, out_port)
        if fid:
            ids.append((dev, fid))
    return ids


def delete_flows(flow_ids):
    """
    Delete specific flow rules.

    Args:
        flow_ids (list): List of (device_id, flow_id) tuples to delete.
    """
    for device_id, flow_id in flow_ids:
        _delete(f"flows/{device_id}/{flow_id}")


def clear_all_app_flows():
    """
    Clear all flow rules installed by this application.
    """
    _delete(f"flows/application/{APP_ID}")


# ----- display helpers -----

def _short_dev(d):
    """
    Shorten a device ID for display.

    Args:
        d (str): Full device ID.

    Returns:
        str: Shortened device ID (e.g., 'of:0000000000000002' -> 's2').
    """
    return d.split(":")[-1].lstrip("0") or "0"

def _short(path):
    """
    Shorten a path of device IDs for display.

    Args:
        path (list): List of device IDs.

    Returns:
        str: Shortened path string (e.g., 's1 -> s2 -> s4').
    """
    return " -> ".join(_short_dev(d) for d in path)

def _topo_key(G, host_loc, host_ip):
    """
    Generate a hashable key representing the current topology.

    Args:
        G (nx.DiGraph): The network graph.
        host_loc (dict): Host locations.
        host_ip (dict): Host IP addresses.

    Returns:
        tuple: A hashable representation of the topology.
    """
    return (
        frozenset(G.nodes()),
        frozenset(G.edges()),
        frozenset((mac, host_ip.get(mac, ""), dev, port)
                  for mac, (dev, port) in host_loc.items()),
    )

def _print_topology(G, host_loc, host_ip):
    """
    Print the current network topology.

    Args:
        G (nx.DiGraph): The network graph.
        host_loc (dict): Host locations.
        host_ip (dict): Host IP addresses.
    """
    print(f"=== Devices ({len(G.nodes())}) ===")
    for n in sorted(G.nodes()):
        print(f"  {_short_dev(n)}  ({n})")

    print(f"=== Links ({len(G.edges())}) ===")
    for u, v in sorted(G.edges()):
        print(f"  {_short_dev(u)} -> {_short_dev(v)}")

    print(f"=== Hosts ({len(host_loc)}) ===")
    if host_loc:
        for mac, (dev, port) in sorted(host_loc.items()):
            print(f"  {mac}  ip={host_ip.get(mac, '?')}  @ {_short_dev(dev)} port {port}")
    else:
        print("  (none — run pingall in Mininet)")
    print()

def _print_link_util(G):
    """
    Print link utilization in the graph.

    Args:
        G (nx.DiGraph): The network graph with utilization data.
    """
    print("--- link utilization ---")
    for u, v, d in sorted(G.edges(data=True)):
        bar = "#" * int(d["util"] * 40)
        print(f"  {_short_dev(u)} -> {_short_dev(v)}: {d['util']*100:5.1f}% |{bar}")
    print()


# ----- main loop -----

def main(pairs):
    """
    Main loop for the VNF routing application.

    Args:
        pairs (list or None): List of (src_mac, dst_mac) tuples for explicit pairs,
                              or None for auto-discover mode.
    """
    auto     = (pairs is None)
    current  = {}   # (src_mac, dst_mac) -> (path, cost)
    prev_topo = None
    missing_warned: set = set()

    print(f"[init] VNF starting, app_id={APP_ID}")
    print(f"[init] managing pairs: {'auto-discover' if auto else pairs}")
    print(f"[init] reroute threshold = new < {REROUTE_THRESHOLD} * old cost")
    print()

    while True:
        try:
            G, link_ports, host_loc, host_ip = build_graph()

            # ── topology change detection ─────────────────────────────────────
            cur_topo = _topo_key(G, host_loc, host_ip)
            if cur_topo != prev_topo:
                label = "[init]" if prev_topo is None else "[topo changed]"
                print(f"{label} devices={len(G.nodes())} "
                      f"links={len(G.edges())} hosts={len(host_loc)}")
                _print_topology(G, host_loc, host_ip)
                prev_topo = cur_topo
                # Drop cached routes for pairs whose hosts went offline.
                # Forces clean [NEW] re-installation when hosts come back.
                for key in list(current.keys()):
                    sm, dm = key
                    if sm not in host_loc or dm not in host_loc:
                        entry = current.pop(key)
                        if len(entry) == 3:
                            delete_flows(entry[2])

            # ── derive active pairs ───────────────────────────────────────────
            if auto:
                # All unordered host combos discovered by ONOS.
                # install_path already installs forward + reverse, so we
                # only need (a, b) once (sorted to avoid duplicates).
                macs = sorted(host_loc.keys())
                active_pairs = [
                    (macs[i], macs[j])
                    for i in range(len(macs))
                    for j in range(i + 1, len(macs))
                ]
            else:
                active_pairs = pairs

            # ── per-pair host discovery warning (printed once per transition) ──
            for src_mac, dst_mac in active_pairs:
                for mac in (src_mac, dst_mac):
                    if mac not in host_loc and mac not in missing_warned:
                        print(f"[wait] host not yet discovered: {mac} "
                              f"(run pingall in mininet)")
                        missing_warned.add(mac)
                    elif mac in host_loc:
                        missing_warned.discard(mac)

            # ── routing ───────────────────────────────────────────────────────
            pending = {}   # decisions: key -> (new_path, new_cost)
            for src_mac, dst_mac in active_pairs:
                if src_mac not in host_loc or dst_mac not in host_loc:
                    continue

                src_dev, src_host_port = host_loc[src_mac]
                dst_dev, dst_host_port = host_loc[dst_mac]
                src_ip, dst_ip = host_ip[src_mac], host_ip[dst_mac]

                if src_dev == dst_dev:
                    # Same switch: path is just [switch], output directly to dst port.
                    new_path = [src_dev]
                    new_cost = 0.0
                else:
                    try:
                        new_path = nx.shortest_path(G, src_dev, dst_dev, weight="weight")
                    except nx.NetworkXNoPath:
                        print(f"[err] no path {_short_dev(src_dev)} -> {_short_dev(dst_dev)}")
                        continue
                    new_cost = path_cost(G, new_path)

                key = (src_mac, dst_mac)
                old = current.get(key)

                if old is None:
                    print(f"[NEW]     {src_mac} -> {dst_mac}: "
                          f"{_short(new_path)}  cost={new_cost:.3f}")
                    pending[key] = (new_path, new_cost)
                elif new_path != old[0]:
                    try:
                        old_current_cost = path_cost(G, old[0])
                    except (KeyError, nx.NetworkXError):
                        old_current_cost = float("inf")
                    if new_cost < old_current_cost * REROUTE_THRESHOLD:
                        print(f"[REROUTE] {src_mac} -> {dst_mac}: "
                              f"{_short(old[0])} (cost {old_current_cost:.3f}) "
                              f"--> {_short(new_path)} (cost {new_cost:.3f})")
                        pending[key] = (new_path, new_cost)

            # ── make-before-break flow update ─────────────────────────────────
            if pending:
                # 1. install new flows first (make)
                installed = {}
                for key, (new_path, new_cost) in pending.items():
                    src_mac, dst_mac = key
                    if src_mac not in host_loc or dst_mac not in host_loc:
                        continue  # host went offline mid-cycle; skip safely
                    _, src_port = host_loc[src_mac]
                    _, dst_port = host_loc[dst_mac]
                    src_ip, dst_ip = host_ip[src_mac], host_ip[dst_mac]
                    fwd = install_path(new_path, src_ip, dst_ip, link_ports, dst_port)
                    rev = install_path(list(reversed(new_path)), dst_ip, src_ip, link_ports, src_port)
                    installed[key] = (new_path, new_cost, fwd + rev)

                # 2. brief wait for new flows to propagate to all switches
                time.sleep(0.1)

                # 3. delete old flows then commit (break)
                for key, entry in installed.items():
                    old = current.get(key)
                    if old and len(old) == 3:
                        old_flows = set(old[2])
                        new_flows = set(entry[2])
                        to_delete = old_flows - new_flows
                        
                        if to_delete:
                            delete_flows(to_delete)
                    current[key] = entry

                print(f"[install] {len(installed)} pair(s) reprogrammed")
                _print_link_util(G)

        except requests.exceptions.ConnectionError:
            print("[err] cannot reach ONOS. Is the controller up?")
        except Exception as e:
            print(f"[err] {type(e).__name__}: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    import sys

    # Usage:
    #   python vnf_routing.py                          # auto-discover all pairs
    #   python vnf_routing.py SRC_MAC,DST_MAC ...      # explicit pairs
    #
    # Example explicit:
    #   python vnf_routing.py 00:00:00:00:00:01,00:00:00:00:00:03 \
    #                         00:00:00:00:00:02,00:00:00:00:00:04

    if len(sys.argv) > 1:
        pairs = []
        for arg in sys.argv[1:]:
            parts = arg.split(",")
            if len(parts) != 2:
                print(f"[error] bad pair '{arg}': expected SRC_MAC,DST_MAC")
                sys.exit(1)
            pairs.append((parts[0].strip(), parts[1].strip()))
        print(f"[info] explicit pairs ({len(pairs)}):")
        for s, d in pairs:
            print(f"  {s} → {d}")
    else:
        pairs = None
        print("[info] no pairs given — auto-discover mode")
        print("[info] all host combos from ONOS will be managed automatically")

    print()
    try:
        main(pairs)
    except KeyboardInterrupt:
        print("\n[exit] clearing flow rules...")
        clear_all_app_flows()
