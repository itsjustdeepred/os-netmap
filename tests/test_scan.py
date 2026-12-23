"""Offline tests of the port scan backend: nmap XML parsing and the address check."""

import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src', 'opnsense', 'scripts', 'netmap'))

import scan  # noqa: E402

XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/>
<address addr="10.0.20.50" addrtype="ipv4"/><address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="Espressif"/>
<hostnames><hostname name="plug.lan" type="PTR"/></hostnames>
<ports><extraports state="closed" count="197"/>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="lighttpd" version="1.4" method="probed"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/></port>
<port protocol="tcp" portid="8081"><state state="closed"/><service name="blackice-icecap"/></port>
</ports>
<os><osmatch name="Linux 4.x" accuracy="96"/><osmatch name="Linux 5.x" accuracy="90"/></os>
</host><runstats><finished elapsed="12.5"/></runstats></nmaprun>"""

IFCONFIG = """igc0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tinet 192.168.1.186 netmask 0xffffff00 broadcast 192.168.1.255
vlan0.20: flags=8863<UP> metric 0 mtu 1500
\tinet 10.0.20.1 netmask 0xffffff00 broadcast 10.0.20.255
wg1: flags=8051<UP> metric 0 mtu 1420
\tinet 10.2.0.2 netmask 0xffffffff
igc3: flags=8863<UP> metric 0 mtu 1500
\tinet 192.168.8.2 netmask 0xffffff00 broadcast 192.168.8.255
"""

# two uplinks: igc0 (in use, default route) and igc3 (LTE, standby)
CONFIG = """<opnsense><interfaces>
<wan><if>igc0</if><ipaddr>192.168.1.186</ipaddr></wan>
<opt7><if>igc3</if><ipaddr>192.168.8.2</ipaddr></opt7>
<opt2><if>vlan0.20</if><ipaddr>10.0.20.1</ipaddr></opt2>
</interfaces><OPNsense><Gateways>
<gateway_item><interface>wan</interface><ipprotocol>inet</ipprotocol><gateway>192.168.1.1</gateway></gateway_item>
<gateway_item><interface>opt7</interface><ipprotocol>inet</ipprotocol><gateway>192.168.8.1</gateway></gateway_item>
</Gateways></OPNsense></opnsense>"""


class ParseTest(unittest.TestCase):
    def test_parse(self):
        r = scan.parse_xml(XML)
        self.assertTrue(r['up'])
        self.assertEqual(r['mac'], 'aa:bb:cc:00:11:22')
        self.assertEqual([p['port'] for p in r['ports']], [80, 443])  # closed ports are left out
        self.assertEqual(r['ports'][1]['tunnel'], 'ssl')
        self.assertEqual(r['closed'], 197)
        self.assertEqual(r['os'][0], {'name': 'Linux 4.x', 'accuracy': 96})
        self.assertEqual(r['hostnames'], ['plug.lan'])


class AllowedTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop('NETMAP_ALLOW_ANY', None)
        run = mock.Mock(side_effect=lambda cmd, **kw: mock.Mock(
            stdout=IFCONFIG if cmd[0] == 'ifconfig' else 'interface: igc0\n'))
        self.patch = mock.patch.object(scan.subprocess, 'run', run)
        self.patch.start()
        self.tmp = tempfile.NamedTemporaryFile('w', suffix='.xml')
        self.tmp.write(CONFIG)
        self.tmp.flush()
        self.config = mock.patch.object(scan, 'CONFIG_XML', self.tmp.name)
        self.config.start()

    def tearDown(self):
        self.patch.stop()
        self.config.stop()
        self.tmp.close()

    def test_lan_device_allowed(self):
        self.assertIsNone(scan.allowed('10.0.20.50'))

    def test_refused(self):
        self.assertIn('uplink', scan.allowed('192.168.1.10'))       # provider network
        self.assertIn('firewall itself', scan.allowed('10.0.20.1'))
        self.assertIn('not on a network', scan.allowed('10.9.9.9'))
        self.assertIn('private', scan.allowed('8.8.8.8'))
        self.assertIn('not an IPv4', scan.allowed('nonsense'))

    def test_second_address_of_the_firewall_refused(self):
        out = IFCONFIG.replace('broadcast 10.0.20.255\n', 'broadcast 10.0.20.255\n'
                               '\tinet 10.0.20.254 netmask 0xffffff00 broadcast 10.0.20.255 vhid 1\n')
        with mock.patch.object(scan.subprocess, 'run', lambda cmd, **kw: mock.Mock(
                stdout=out if cmd[0] == 'ifconfig' else 'interface: igc0\n')):
            self.assertIn('firewall itself', scan.allowed('10.0.20.254'))
            self.assertIsNone(scan.allowed('10.0.20.50'))

    def test_standby_uplink_refused(self):
        # the default route is on igc0; igc3 is an uplink too, known from its gateway
        self.assertEqual(scan.uplink_interfaces(), {'igc0', 'igc3'})
        self.assertIn('uplink', scan.allowed('192.168.8.1'))

    def test_without_configuration_the_default_route_still_counts(self):
        with mock.patch.object(scan, 'CONFIG_XML', '/nonexistent/config.xml'):
            self.assertEqual(scan.uplink_interfaces(), {'igc0'})
            self.assertIn('uplink', scan.allowed('192.168.1.10'))
            self.assertIsNone(scan.allowed('10.0.20.50'))


class RecordTest(unittest.TestCase):
    MAC = 'aa:bb:cc:00:11:22'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patch = mock.patch.object(scan, 'STATE_DIR', self.tmp.name)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def record(self, age):
        # our own pid stands for a process that is alive
        scan.save(self.MAC, {'mac': self.MAC, 'ip': '10.0.20.50', 'profile': 'quick', 'status': 'running',
                             'started': scan.time.time() - age, 'pid': os.getpid()})

    def test_reason_of_a_failed_scan(self):
        def nmap(cmd, **kw):
            with open(cmd[cmd.index('-oX') + 1], 'w') as fh:
                fh.write('<?xml version="1.0"?>\n<nmaprun>\n')
            return mock.Mock(returncode=1, stderr='Failed to open device vlan0.20\nQUITTING!\n')
        with mock.patch.object(scan.subprocess, 'run', nmap), mock.patch.object(scan, 'nmap_binary', lambda: 'nmap'):
            scan.run(self.MAC, '10.0.20.50', 'quick')
        result = scan.status(self.MAC)
        self.assertEqual(result['status'], 'error')
        self.assertIn('Failed to open device', result['message'])

    def test_failed_write_leaves_no_file_behind(self):
        with mock.patch.object(scan.json, 'dump', side_effect=OSError(28, 'No space left on device')):
            with self.assertRaises(OSError):
                scan.save(self.MAC, {})
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_running(self):
        self.record(30)
        self.assertEqual(scan.status(self.MAC)['status'], 'running')
        self.assertEqual(scan.running_scans(), 1)

    def test_record_of_a_scan_cut_off_by_a_restart(self):
        self.record(86400)
        self.assertEqual(scan.status(self.MAC)['status'], 'error')
        self.assertEqual(scan.running_scans(), 0)


if __name__ == '__main__':
    unittest.main()
