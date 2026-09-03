// Gate: No provider-specific branching in Coordinator domain code, and no
// forbidden cross-layer imports.
import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { ok, fail } from './_util.mjs';

const all = execSync('git ls-files --cached --others --exclude-standard', { encoding: 'utf8' })
  .split('\n')
  .filter((f) => /\.ts$/.test(f) && !f.includes('/node_modules/'));

// Domain code that MUST be provider-neutral. The only place provider identity may
// appear is the adapter layer (packages/execution-ports) and tests/docs.
const DOMAIN = (f) =>
  /^(services\/coordinator|services\/state-projector|packages\/contracts|packages\/context-builder|packages\/global-state|runtimes\/solver|apps\/coordinator-service)\/src\//.test(
    f,
  );

// Provider identifiers (task B.2 list + common ones). Word-boundary, case-insensitive.
const PROVIDER =
  /\b(openai|anthropic|gemini|deepseek|\bkimi\b|qwen|mistral|cohere|ollama|\bgpt-|claude-\d)\b/i;

const providerHits = [];
for (const f of all.filter(DOMAIN)) {
  const text = readFileSync(f, 'utf8');
  text.split('\n').forEach((line, i) => {
    const code = line.replace(/\/\/.*$/, ''); // ignore trailing line comments
    if (PROVIDER.test(code)) providerHits.push(`${f}:${i + 1}: ${line.trim()}`);
  });
}

// Forbidden import layering.
const RULES = [
  {
    when: (f) => f.startsWith('runtimes/solver/src/'),
    forbid: /@xlayer\/coordinator/,
    why: 'solver must not import coordinator authority',
  },
  {
    when: (f) => f.startsWith('services/coordinator/src/'),
    forbid: /@xlayer\/solver/,
    why: 'coordinator must not import concrete solver runtime (inject via port)',
  },
  {
    when: (f) => f.startsWith('packages/contracts/src/'),
    forbid: /@xlayer\/(?!contracts)/,
    why: 'contracts must not depend on other @xlayer packages',
  },
  {
    when: (f) => f.startsWith('packages/global-state/src/'),
    forbid: /@xlayer\/(coordinator|solver|coordinator-service)/,
    why: 'global-state must not import coordinator/solver',
  },
];
const importHits = [];
for (const f of all) {
  const rules = RULES.filter((r) => r.when(f));
  if (!rules.length) continue;
  const text = readFileSync(f, 'utf8');
  text.split('\n').forEach((line, i) => {
    if (!/\b(import|export)\b/.test(line) || !/from\s+['"]/.test(line)) return;
    for (const r of rules)
      if (r.forbid.test(line)) importHits.push(`${f}:${i + 1}: ${r.why} -> ${line.trim()}`);
  });
}

let bad = false;
if (providerHits.length) {
  bad = true;
  console.error('Provider-specific tokens in domain code:');
  providerHits.forEach((x) => console.error('  ' + x));
}
if (importHits.length) {
  bad = true;
  console.error('Forbidden imports:');
  importHits.forEach((x) => console.error('  ' + x));
}
if (bad) fail('provider-branch / forbidden-import scan failed');
ok(
  `provider-neutral domain confirmed (${all.filter(DOMAIN).length} domain files) + import layering clean`,
);
