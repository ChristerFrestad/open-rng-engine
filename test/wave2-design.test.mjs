// Wave 2 design text fixes (CoS 22:32 on WAVE2-CHECK-RESULT bccb51f1): weightedPick P(L>=2) = 27/100, and the seven
// serial df > 2000 rows carry Quant's exact lambda80 / MDD80 (the [A4] normal approximation is dropped).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const doc = readFileSync('verification/df-design-v3-wave2.md', 'utf8');
const row = (id) => doc.split('\n').find((l) => l.startsWith(`| ${id} |`));
test('wave 2 design: 27/100 (fix 1), no 27/50', () => { assert.match(doc, /p0p1 \+ p0p2 \+ p1p2 = 27\/100/); assert.doesNotMatch(doc, /27\/50/); });
test('wave 2 design: seven exact serial lambda80 / MDD80 values (fix 2)', () => {
  const X = { 'serial/min-1-max-53': ['360.73', '6.066e-03'], 'serial/lehmer-52': ['360.73', '6.066e-03'], 'serial/min-0-max-54': ['373.95', '6.296e-03'],
    'serial/min-0-max-4294967296': ['440.05', '7.446e-03'], 'serial/min-0-max-281474976710656': ['440.05', '7.446e-03'], 'serial/min-0-max-100': ['678.00', '1.159e-02'],
    'serial/min-0-max-4294967297': ['4253.37', '7.379e-02'] };
  for (const [id, [lam, eps]] of Object.entries(X)) { const c = row(id).split('|').map((x) => x.trim()); assert.deepEqual(c.slice(-3, -1), [lam, eps], id); }
  for (const old of ['365.76', '378.99', '445.15', '683.28', '4261.71']) assert.ok(!doc.includes(old), old);
});
