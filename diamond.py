r"""
Diamond topology for SDN least-load routing demo.

       s2
      /  \
   s1      s4
      \  /
       s3

h1, h2 attached to s1
h3, h4 attached to s4

Two equal-hop-count paths between s1 and s4:
  Path A: s1 -> s2 -> s4
  Path B: s1 -> s3 -> s4

Run with:
  sudo mn --custom diamond.py --topo diamond \
          --controller=remote,ip=127.0.0.1,port=6653 \
          --switch=ovsk,protocols=OpenFlow13
"""

from mininet.topo import Topo


class DiamondTopo(Topo):
    def build(self):
        # switches
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')
        s4 = self.addSwitch('s4', protocols='OpenFlow13')

        # diamond core (with bandwidth limits so iperf can saturate)
        # Note: tc bandwidth caps require --link=tc on mn cmdline,
        # otherwise these bw values are ignored.
        self.addLink(s1, s2)
        self.addLink(s1, s3)
        self.addLink(s2, s4)
        self.addLink(s3, s4)

        # hosts
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')
        h4 = self.addHost('h4', ip='10.0.0.4/24', mac='00:00:00:00:00:04')

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s4)
        self.addLink(h4, s4)


topos = {'diamond': (lambda: DiamondTopo())}