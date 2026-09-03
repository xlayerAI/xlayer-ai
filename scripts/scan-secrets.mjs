// Secret scan over owned, tracked (or to-be-tracked) files.
import { execSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { ok, fail } from './_util.mjs';

const files = execSync('git ls-files --cached --others --exclude-standard', { encoding: 'utf8' })
  .split('\n')
  .filter(Boolean)
  .filter(
    (f) =>
      /^(packages|services|runtimes|apps|tests|scripts|docs)\//.test(f) ||
      [
        'package.json',
        'pnpm-workspace.yaml',
        '.npmrc',
        'tsconfig.base.json',
        'tsconfig.json',
        'vitest.config.ts',
        'eslint.config.js',
      ].includes(f),
  )
  .filter((f) => !f.includes('/node_modules/'))
  .filter((f) => {
    try {
      return statSync(f).size < 2_000_000;
    } catch {
      return false;
    }
  });

// Patterns for REAL secret material (not the words "secret"/"credential" used as identifiers).
const PATTERNS = [
  [/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, 'private key block'],
  [/\bsk-[A-Za-z0-9]{20,}\b/, 'openai-style secret key'],
  [/\bghp_[A-Za-z0-9]{30,}\b/, 'github personal token'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'aws access key id'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, 'slack token'],
  [
    /\b(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['"][A-Za-z0-9/+_.=-]{16,}['"]/i,
    'hardcoded credential literal',
  ],
];
const ALLOW = /EXAMPLE|PLACEHOLDER|REDACTED|<[^>]+>|process\.env|xxxx|dummy|fake-|no-secret/i;
const findings = [];
for (const f of files) {
  let text;
  try {
    text = readFileSync(f, 'utf8');
  } catch {
    continue;
  }
  text.split('\n').forEach((line, i) => {
    for (const [re, label] of PATTERNS) {
      if (re.test(line) && !ALLOW.test(line)) findings.push(`${f}:${i + 1}: ${label}`);
    }
  });
}
if (findings.length) {
  findings.forEach((x) => console.error('  ' + x));
  fail(`secret scan found ${findings.length} candidate(s)`);
}
ok(`secret scan clean over ${files.length} owned files`);
