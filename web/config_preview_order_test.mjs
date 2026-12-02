/**
 * Muster-Hosts stehen in der Vorschau hinter expliziten Hosts.
 * Run: node web/config_preview_order_test.mjs
 */
import { renderSSHConfigPreview, sortedHosts } from './config-preview.js';

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const hosts = [
  { id: '1', alias: '*.example', host_name: '%h', user: 'name@example.org', sort_order: 0 },
  { id: '2', alias: 'web.example', host_name: 'web.example', user: 'deploy', sort_order: 5 },
  { id: '3', alias: '10.0.0.*', host_name: '%h', user: 'name@example.org', sort_order: 1 },
  { id: '4', alias: 'db.example', host_name: 'db.example', user: 'admin', sort_order: 2 },
];

const preview = renderSSHConfigPreview(hosts, []);
const web = preview.indexOf('Host web.example\n');
const db = preview.indexOf('Host db.example\n');
const star = preview.indexOf('Host *.example\n');
const net = preview.indexOf('Host 10.0.0.*\n');
assert(web >= 0 && db >= 0 && star >= 0 && net >= 0, preview);
assert(db < web && web < star && star < net, preview);
assert(preview.includes('User name@example.org'), preview);

const listed = sortedHosts(hosts).map((h) => h.alias);
assert(listed[0] === '*.example', `Liste bleibt bei sort_order: ${listed.join(',')}`);

console.log('config_preview_order_test ok');
