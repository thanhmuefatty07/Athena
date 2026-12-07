import fs from 'node:fs';
import path from 'node:path';

const lockPath = path.resolve(process.cwd(), 'package-lock.json');
const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
const packages = lock.packages || {};

const HARD_FORBIDDEN = [
  /Commons-Clause/i,
  /PROPRIETARY/i,
  /UNLICENSED/i,
  /\bAGPL\b/i,
  /\bSSPL\b/i,
];

const ALLOWED_TOKENS = new Set([
  'MIT',
  'MIT-0',
  'Apache-2.0',
  'ISC',
  'BSD',
  'BSD-2-Clause',
  'BSD-3-Clause',
  '0BSD',
  'BlueOak-1.0.0',
  'CC0-1.0',
  'CC-BY-3.0',
  'CC-BY-4.0',
  'Unlicense',
  'Python-2.0',
  'MPL-2.0',
  'EPL-2.0',
  'Zlib',
  'WTFPL',
]);

function resolveDiskLicense(pkgPath) {
  const absDir = path.resolve(process.cwd(), pkgPath);
  try {
    const pj = JSON.parse(fs.readFileSync(path.join(absDir, 'package.json'), 'utf8'));
    if (typeof pj.license === 'string' && pj.license.trim()) return pj.license.trim();
    if (Array.isArray(pj.licenses) && pj.licenses.length > 0) {
      return pj.licenses.map((l) => l.type || l).filter(Boolean).join(' OR ');
    }
  } catch {
    // ignore missing package.json
  }
  for (const name of ['LICENSE', 'LICENSE.md', 'LICENSE-MIT', 'license', 'license.txt']) {
    const full = path.join(absDir, name);
    if (fs.existsSync(full)) {
      const head = fs.readFileSync(full, 'utf8').slice(0, 600);
      if (/The MIT License|Permission is hereby granted, free of charge/i.test(head)) return 'MIT';
      if (/Apache License,?\s*Version 2\.0/i.test(head)) return 'Apache-2.0';
      if (/ISC License/i.test(head)) return 'ISC';
    }
  }
  return '';
}

function isPermissive(expr) {
  if (!expr) return false;
  for (const pat of HARD_FORBIDDEN) {
    if (pat.test(expr)) return false;
  }
  const hasOr = /\s+OR\s+|\s*\/\s*/i.test(expr);
  const tokens = expr
    .replace(/[()]/g, ' ')
    .split(/\s+(?:OR|AND)\s+|\s*\/\s*/i)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) return false;
  if (hasOr) {
    // Dual-licensed: must have at least one explicitly allowed permissive/EPL/MPL branch (e.g. EPL-2.0 in EPL-2.0 OR GPL-3.0-or-later)
    return tokens.some((t) => ALLOWED_TOKENS.has(t));
  }
  // Single or AND-combined: forbid any GPL/LGPL and require every token in ALLOWED_TOKENS
  if (/\b(?:GPL|LGPL)\b/i.test(expr)) return false;
  return tokens.every((t) => ALLOWED_TOKENS.has(t));
}

const violations = [];
const counts = {};
let total = 0;

for (const [pkgPath, meta] of Object.entries(packages)) {
  if (!pkgPath) continue;
  total += 1;
  let lic = typeof meta.license === 'string'
    ? meta.license
    : Array.isArray(meta.licenses)
      ? meta.licenses.map((l) => l.type || l).join(' OR ')
      : '';
  if (!lic) {
    lic = resolveDiskLicense(pkgPath);
  }
  counts[lic || 'UNKNOWN'] = (counts[lic || 'UNKNOWN'] || 0) + 1;
  if (!isPermissive(lic)) {
    violations.push({ pkgPath, license: lic || 'MISSING' });
  }
}

console.log(`Checked ${total} resolved packages in package-lock.json`);
console.log('License distribution:', JSON.stringify(counts, null, 2));

if (violations.length > 0) {
  console.error('License violations detected:');
  for (const v of violations) {
    console.error(` - ${v.pkgPath}: ${v.license}`);
  }
  process.exit(1);
}
console.log('PASS: 0 GPL/AGPL/SSPL/Commons-Clause/unverified dependencies.');
