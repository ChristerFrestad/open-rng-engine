// A25-8 L-5 (CoS 21:55): JOURNAL tags are parsed strictly (exactly 64 lowercase hex), as in EVENTS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { splitKey, macFn, journalGenesis, journalLine, verifyJournal } from '../verification/harness/a25-8-ckpt.mjs';

const mac = macFn(splitKey(Buffer.alloc(32, 7), 'j').K_mac);
function journal(n) {
  let prev = journalGenesis(mac, 'j', 'pd'); const ls = [];
  for (let i = 0; i < n; i++) { const r = journalLine(mac, prev, { seq: i, part_key: 'S01/0', gen: i }); ls.push(r.line.toString('utf8')); prev = r.tag; }
  return ls;
}
const v = (ls) => verifyJournal(mac, Buffer.from(ls.join(''), 'utf8'), 'j', 'pd');

test('L-5: a valid journal verifies', () => { assert.equal(v(journal(3)).lines.length, 3); assert.equal(v([]).lines.length, 0); });
test('L-5: trailing junk, uppercase, short, long or missing tag is refused', () => {
  const ls = journal(2);
  const mut = [
    (l) => l.replace(/\n$/, 'zz\n'), (l) => l.replace(/\t([0-9a-f]+)\n$/, (_, t) => `\t${t.toUpperCase()}\n`), (l) => l.replace(/[0-9a-f]\n$/, '\n'),
    (l) => l.replace(/\n$/, '0\n'), (l) => l.replace(/\t[0-9a-f]+\n$/, '\n'), (l) => l.replace(/\t/, '\t '), (l) => l.replace(/\n$/, ' \n'),
  ];
  for (const [i, m] of mut.entries()) for (const at of [0, 1]) {
    const x = [...ls]; x[at] = m(x[at]);
    assert.notEqual(x[at], ls[at], `mutation ${i} changed the line`);
    assert.throws(() => v(x), /journal-(tag-format|mac)/, `mutation ${i} at line ${at}`);
  }
});
test('L-5: the format check fires before the MAC (uppercase of a correct tag is a format error)', () => {
  const x = journal(1); x[0] = x[0].replace(/\t([0-9a-f]+)\n$/, (_, t) => `\t${t.toUpperCase()}\n`);
  assert.throws(() => v(x), /journal-tag-format at 0/);
});
