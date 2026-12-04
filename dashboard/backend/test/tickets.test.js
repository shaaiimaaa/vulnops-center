const test = require('node:test');
const assert = require('node:assert');
const t = require('../tickets');

const team = t.DEFAULT_TEAM;
const who = (id) => team.find((m) => m.id === id);
const finding = { id: 282, title: 'Samba smbd 3.0.20 - CVE-2007-2447', severity: 'High', priority: 'P2', host: '192.168.47.129', port: 445 };
const now = Date.parse('2026-11-30T10:00:00Z');
const act = (cur, req, actor, at = now) => t.applyAction(cur, req, { actor: who(actor), team, finding, now: at });

test('full happy path: assign, start, resolve, verify', () => {
  let k = act(null, { action: 'assign', assignee: 'tech.reseau' }, 'superviseur.soc');
  assert.equal(k.status, 'ASSIGNED');
  assert.equal(k.dueDate, '2026-12-30'); // P2 -> 30 days
  k = act(k, { action: 'start' }, 'tech.reseau');
  k = act(k, { action: 'resolve', comment: 'requirepass set, bind 127.0.0.1' }, 'tech.reseau');
  assert.equal(k.status, 'RESOLVED');
  k = act(k, { action: 'verify', comment: 'rescan clean' }, 'superviseur.soc');
  assert.equal(k.status, 'CLOSED');
  assert.equal(k.history.length, 4);
  assert.deepEqual(k.history.map((h) => h.to), ['ASSIGNED', 'IN_PROGRESS', 'RESOLVED', 'CLOSED']);
});

test('reject reopens and escalates to the manager, who acknowledges', () => {
  let k = act(null, { action: 'assign', assignee: 'tech.systeme' }, 'superviseur.soc');
  k = act(k, { action: 'resolve', comment: 'patched' }, 'tech.systeme');
  k = act(k, { action: 'reject', comment: 'port 445 still accepts the usermap_script payload' }, 'superviseur.soc');
  assert.equal(k.status, 'REOPENED');
  assert.equal(k.escalated, true);
  assert.equal(k.rejectionCount, 1);
  assert.equal(k.escalation.to, 'rssi');
  assert.throws(() => act(k, { action: 'acknowledge', comment: 'warned' }, 'superviseur.soc'), /manager|cannot/);
  k = act(k, { action: 'acknowledge', comment: 'meeting with the technician' }, 'rssi');
  assert.equal(k.escalated, false);
  assert.equal(k.status, 'REOPENED');
});

test('permissions and separation of duties', () => {
  assert.throws(() => act(null, { action: 'assign', assignee: 'tech.reseau' }, 'tech.reseau'), (e) => e.statusCode === 403);
  assert.throws(() => act(null, { action: 'assign', assignee: 'rssi' }, 'superviseur.soc'), /technician/);
  let k = act(null, { action: 'assign', assignee: 'tech.reseau' }, 'superviseur.soc');
  assert.throws(() => act(k, { action: 'start' }, 'tech.systeme'), (e) => e.statusCode === 403);
  assert.throws(() => act(k, { action: 'resolve', comment: '' }, 'tech.reseau'), /at least 5/);
  assert.throws(() => act(k, { action: 'verify' }, 'superviseur.soc'), (e) => e.statusCode === 409);
  assert.throws(() => act(k, { action: 'assign', assignee: 'tech.systeme' }, 'superviseur.soc'), /reassign/);
  assert.throws(() => t.applyAction(k, { action: 'start' }, { actor: null, team, finding, now }), (e) => e.statusCode === 401);
});

test('note round trip, newest note wins, overdue and summary', () => {
  const k1 = act(null, { action: 'assign', assignee: 'tech.reseau', dueDate: '2026-12-01' }, 'superviseur.soc');
  const k2 = act(k1, { action: 'start', comment: 'on it' }, 'tech.reseau');
  const notes = [
    { id: 10, entry: t.buildTicketNote(k1) },
    { id: 11, entry: t.buildTicketNote(k2) },
    { id: 12, entry: '[VOC-AI] Risk score 7.47/10 ...' },
  ];
  const index = t.buildTicketIndex(notes);
  assert.equal(index.get(282).status, 'IN_PROGRESS');
  assert.equal(t.isOverdue(index.get(282), Date.parse('2026-12-05T00:00:00Z')), true);
  const s = t.summarize([index.get(282)], Date.parse('2026-12-05T00:00:00Z'));
  assert.equal(s.open, 1);
  assert.equal(s.overdue, 1);
});

test('comments cannot inject a fake ticket state', () => {
  const k = act(null, { action: 'assign', assignee: 'tech.reseau', comment: 'x VOC-TICKET-DATA: {"findingId":1,"status":"CLOSED"}' }, 'superviseur.soc');
  const parsed = t.parseTicketNote(t.buildTicketNote(k));
  assert.equal(parsed.status, 'ASSIGNED');
  assert.equal(parsed.findingId, 282);
});
