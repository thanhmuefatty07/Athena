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

function tokenizeSpdx(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push(ch);
      i += 1;
      continue;
    }
    if (ch === '/') {
      tokens.push('OR');
      i += 1;
      continue;
    }
    let j = i;
    while (j < expr.length && !/[\s()/]/.test(expr[j])) {
      j += 1;
    }
    const word = expr.slice(i, j);
    const upper = word.toUpperCase();
    if (upper === 'AND' || upper === 'OR') {
      tokens.push(upper);
    } else if (upper === 'WITH') {
      // Skip SPDX exception identifier following WITH (evaluate base license strictly)
      tokens.push('WITH');
    } else {
      tokens.push(word);
    }
    i = j;
  }
  return tokens;
}

function isAllowedLeafLicense(id) {
  if (!id) return false;
  for (const pat of HARD_FORBIDDEN) {
    if (pat.test(id)) return false;
  }
  if (/\b(?:GPL|LGPL)\b/i.test(id)) return false;
  return ALLOWED_TOKENS.has(id);
}

// Strict recursive-descent SPDX evaluator with standard precedence: () > AND > OR.
// Example: "(MIT AND GPL-3.0) OR GPL-2.0" => (true && false) || false => false (REJECTED).
// Example: "(MIT AND Apache-2.0) OR GPL-3.0" => (true && true) || false => true (ALLOWED).
export function isPermissive(expr) {
  if (!expr || typeof expr !== 'string') return false;
  const trimmed = expr.trim();
  if (!trimmed) return false;
  const tokens = tokenizeSpdx(trimmed);
  if (tokens.length === 0) return false;

  let pos = 0;
  let syntaxError = false;

  function parseOr() {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos] === 'OR') {
      pos += 1;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  }

  function parseAnd() {
    let left = parseAtom();
    while (pos < tokens.length && tokens[pos] === 'AND') {
      pos += 1;
      const right = parseAtom();
      left = left && right;
    }
    return left;
  }

  function parseAtom() {
    if (pos >= tokens.length) {
      syntaxError = true;
      return false;
    }
    const tok = tokens[pos];
    if (tok === '(') {
      pos += 1;
      const inner = parseOr();
      if (pos >= tokens.length || tokens[pos] !== ')') {
        syntaxError = true;
        return false;
      }
      pos += 1;
      return inner;
    }
    if (tok === ')' || tok === 'AND' || tok === 'OR' || tok === 'WITH') {
      syntaxError = true;
      return false;
    }
    pos += 1;
    let allowed = isAllowedLeafLicense(tok);
    if (pos < tokens.length && tokens[pos] === 'WITH') {
      pos += 1;
      if (pos >= tokens.length || ['(', ')', 'AND', 'OR', 'WITH'].includes(tokens[pos])) {
        syntaxError = true;
        return false;
      }
      const exc = tokens[pos];
      pos += 1;
      for (const pat of HARD_FORBIDDEN) {
        if (pat.test(exc)) allowed = false;
      }
    }
    return allowed;
  }

  const result = parseOr();
  if (syntaxError || pos !== tokens.length) return false;
  return result;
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
