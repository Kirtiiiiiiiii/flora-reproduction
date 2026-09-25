from mininet.topo import Topo

class FloRaTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')

        self.addLink(s1, s2, bw=1000)
        self.addLink(s1, s3, bw=1000)
        self.addLink(s1, s4, bw=1000)

        for i, sw in enumerate([s2, s3, s4], start=1):
            h_a = self.addHost(f'h{2*i-1}')
            h_b = self.addHost(f'h{2*i}')
            self.addLink(h_a, sw, bw=1000)
            self.addLink(h_b, sw, bw=1000)

        h7 = self.addHost('h7')
        h8 = self.addHost('h8')
        self.addLink(h7, s1, bw=1000)
        self.addLink(h8, s1, bw=1000)

topos = {'floratopo': (lambda: FloRaTopo())}
