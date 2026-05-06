#!/usr/bin/env python3
"""
run_mininet.py — Start the SDN diamond topology with static ARP pre-configured.

Bypasses the proxyarp PACKET_OUT issue under Docker/QEMU by:
  1. Pre-loading static ARP entries on every host (no ARP resolution needed).
  2. Sending gratuitous ARPs so ONOS discovers all host locations via PACKET_IN.
  3. Opening the Mininet CLI.

Usage:
  sudo python3 run_mininet.py
"""

import time
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

from diamond import DiamondTopo

CONTROLLER_IP   = '127.0.0.1'
CONTROLLER_PORT = 6653

# Must match diamond.py
HOSTS = {
    'h1': ('10.0.0.1', '00:00:00:00:00:01'),
    'h2': ('10.0.0.2', '00:00:00:00:00:02'),
    'h3': ('10.0.0.3', '00:00:00:00:00:03'),
    'h4': ('10.0.0.4', '00:00:00:00:00:04'),
}


def setup_arp(net):
    """Pre-load static ARP entries so hosts never need to ARP at runtime."""
    for h in net.hosts:
        if h.name not in HOSTS:
            continue
        for other_name, (ip, mac) in HOSTS.items():
            if other_name == h.name:
                continue
            h.cmd(f'arp -s {ip} {mac}')
    print('[setup] Static ARP entries installed on all hosts.')


def announce_hosts(net):
    """
    Gratuitous ARP from each host → ONOS sees PACKET_IN → learns host location.
    This avoids depending on proxyarp PACKET_OUT reaching hosts under Docker/QEMU.
    """
    for h in net.hosts:
        if h.name not in HOSTS:
            continue
        ip   = HOSTS[h.name][0]
        iface = h.defaultIntf().name
        # -A = gratuitous/announce mode, -c 3 = three probes, runs in background
        h.cmd(f'arping -c 3 -A -I {iface} {ip} &')
    time.sleep(3)
    print('[setup] Gratuitous ARPs sent — ONOS should now know all host locations.')


def main():
    setLogLevel('info')

    net = Mininet(
        topo=DiamondTopo(),
        controller=None,
        switch=OVSSwitch,
    )

    net.addController(
        'c0',
        controller=RemoteController,
        ip=CONTROLLER_IP,
        port=CONTROLLER_PORT,
    )

    net.start()

    # Ensure OpenFlow13 on every switch (matches --switch=ovsk,protocols=OpenFlow13)
    for sw in net.switches:
        sw.cmd(f'ovs-vsctl set bridge {sw.name} protocols=OpenFlow13')

    print('[setup] Waiting 5 s for ONOS to register all switches...')
    time.sleep(5)

    setup_arp(net)

    print('[setup] Waiting 2 s before announcing hosts...')
    time.sleep(2)

    announce_hosts(net)

    print()
    print('[ready] Diamond topology is up.')
    print('        Switches : s1  s2  s3  s4')
    print('        Hosts    : h1 10.0.0.1  h2 10.0.0.2  (@ s1)')
    print('                   h3 10.0.0.3  h4 10.0.0.4  (@ s4)')
    print()

    CLI(net)
    net.stop()


if __name__ == '__main__':
    main()
