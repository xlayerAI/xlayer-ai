// Protected xlayer/** hash verification.
// The task pins SHA-256 hashes for xlayer/__init__.py, xlayer/core/__init__.py,
// xlayer/core/events.py.  These files do not exist in this (greenfield) checkout.
// The invariant we can honestly enforce: they remain ABSENT (we never create a
// second/forged xlayer python package), and if ever present must match the pin.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { ok, fail } from './_util.mjs';

const PROTECTED = {
  'xlayer/__init__.py': '29CA8AD8E185066FF64C2B161FF1D7903809F5800ECAD374C20F6007B7988FA1',
  'xlayer/core/__init__.py': 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855',
  'xlayer/core/events.py': '334368C6C4B1B00972DEDAAC7D42C014389A4DAA9B3C8B928E23EA76A5BAA7FA',
};
let absent = 0;
for (const [rel, expected] of Object.entries(PROTECTED)) {
  if (!existsSync(rel)) {
    absent++;
    console.log(`ABSENT (greenfield, not created): ${rel}`);
    continue;
  }
  const actual = createHash('sha256').update(readFileSync(rel)).digest('hex').toUpperCase();
  if (actual !== expected.toUpperCase())
    fail(`protected xlayer hash mismatch: ${rel}\n  expected ${expected}\n  actual   ${actual}`);
  ok(`protected xlayer hash matches: ${rel}`);
}
if (absent === Object.keys(PROTECTED).length)
  ok('all protected xlayer/** paths absent (greenfield) — none created or corrupted');
