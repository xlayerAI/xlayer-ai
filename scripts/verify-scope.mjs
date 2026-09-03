// Verify all changed/untracked tracked-candidate paths are within owned scope
// and never touch the pre-existing product directories.
import { sh, OWNED_PREFIXES, OWNED_ROOT_FILES, FORBIDDEN_PREFIXES, fail, ok } from './_util.mjs';

const lines = sh('git status --porcelain').split('\n').filter(Boolean);
const offenders = [];
for (const line of lines) {
  // porcelain: XY <path> (rename shows "orig -> new")
  const raw = line.slice(3);
  const paths = raw.includes(' -> ') ? raw.split(' -> ') : [raw];
  for (let p of paths) {
    p = p.replace(/^"|"$/g, '');
    const forbidden = FORBIDDEN_PREFIXES.some((f) => p.startsWith(f));
    if (forbidden) {
      offenders.push(`FORBIDDEN product path modified: ${p}`);
      continue;
    }
    const owned = OWNED_PREFIXES.some((pre) => p.startsWith(pre)) || OWNED_ROOT_FILES.has(p);
    if (!owned) offenders.push(`out-of-scope path changed: ${p}`);
  }
}
if (offenders.length) {
  offenders.forEach((o) => console.error('  ' + o));
  fail('scope violations detected');
}
ok(`scope clean (${lines.length} changed paths, all within owned scope)`);
