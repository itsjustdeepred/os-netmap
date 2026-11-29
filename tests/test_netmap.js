// Offline tests of the browser code: node tests/test_netmap.js
'use strict';
const assert = require('assert');
global.window = {};
global.jQuery = function () {};
// the one jQuery helper the data model needs
global.jQuery.each = function (o, fn) {
    if (Array.isArray(o)) { o.forEach(function (v, i) { fn(i, v); }); } else { Object.keys(o || {}).forEach(function (k) { fn(k, o[k]); }); }
};
require('../src/opnsense/www/js/netmap/netmap.js');
const N = window.Netmap;

const kinds = {
    'Shelly Lavatrice': 'plug', 'Lavatrice': 'washer', 'Asciugatrice': 'dryer', 'Lavastoviglie': 'dishwasher',
    'Frigo': 'fridge', 'Forno': 'oven', 'Huawei SmartGrid': 'solar', 'Pompa di Calore': 'climate',
    'Sonos Camera Matrimoniale': 'speaker', 'Hikvision Camera INGRESSO': 'camera', 'Citofono Hikvision (IN)': 'intercom',
    'Access Point Studio': 'ap', 'Proxmox (debian 100)': 'server', 'TV Salotto': 'tv', 'Tab-S9-FE': 'tablet',
    'Synology NAS (VLAN_1)': 'nas', 'Navimow X450': 'vacuum', 'LED Cucina': 'light', 'iPhone': 'phone'
};
for (const [name, kind] of Object.entries(kinds)) {
    assert.strictEqual(N.guessType([name], '')[0], kind, name);
}
assert.deepStrictEqual(N.guessType([''], 'Hangzhou Hikvision Digital Technology'), ['camera', 'manufacturer']);
assert.deepStrictEqual(N.guessType(['aa:bb:cc:dd:ee:ff'], ''), ['unknown', '']);

assert.ok(N.inCidr('10.0.20.5', '10.0.20.1/24'));
assert.ok(!N.inCidr('10.0.21.5', '10.0.20.1/24'));
assert.ok(N.inCidr('192.168.1.10', '192.168.0.0/16'));
assert.ok(!N.inCidr('nonsense', '10.0.0.0/8'));
assert.strictEqual(N.portLabel('17', '67'), 'UDP 67 · DHCP');
assert.strictEqual(N.portLabel('6', '443'), 'TCP 443 · HTTPS');
assert.strictEqual(N.portLabel('tcp', '22'), 'TCP 22 · SSH');
assert.strictEqual(N.portLabel('6', '4007'), 'TCP 4007');

// a device that changed address does not keep the old one (and the traffic of whoever got it)
const m = new N.Model();
m.loadInterfaces([{identifier: 'opt1', description: 'IoT', device: 'vlan0.20', addr4: '10.0.20.1/24', ipv4: [{ipaddr: '10.0.20.1/24'}]}]);
const mac = 'aa:bb:cc:00:11:22';
m.loadHosts([], [], [{mac: mac, ip: '10.0.20.50'}]);
assert.deepStrictEqual(Object.keys(m.hosts[mac].ips), ['10.0.20.50']);
m.loadHosts([], [], [{mac: mac, ip: '10.0.20.77'}, {mac: 'aa:bb:cc:00:11:33', ip: '10.0.20.50'}]);
assert.deepStrictEqual(Object.keys(m.hosts[mac].ips), ['10.0.20.77']);
assert.strictEqual(m.byIp['10.0.20.50'].mac, 'aa:bb:cc:00:11:33');
m.loadHosts([], [], []);
assert.deepStrictEqual(m.hosts, {});
console.log('netmap.js: all tests passed');
