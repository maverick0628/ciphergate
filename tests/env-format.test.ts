import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { formatEnv } from '../src/core/secrets-service.js';

type Entry = { name: string; value: string };

/** The parser of the npm dotenv package (BSD-2-Clause), which has kept this form since version 15. */
function dotenvParse(src: string): Record<string, string> {
  const LINE = /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/gm;
  const out: Record<string, string> = {};
  for (const match of src.replace(/\r\n?/gm, '\n').matchAll(LINE)) {
    const raw = (match[2] ?? '').trim();
    const value = raw.replace(/^(['"`])([\s\S]*)\1$/gm, '$2');
    out[match[1]] = raw.startsWith('"') ? value.replace(/\\n/g, '\n').replace(/\\r/g, '\r') : value;
  }
  return out;
}

const PIECES = [
  "'", '"', '`', '\\', '$', '#', '=', '\n', '\n', '\r', '\r\n', ' ', '\u2028', '\u2029', 'a', 'x y', '!',
  'EVIL=1', '\nEVIL=1\n', 'export EVIL=1', 'EVIL: 1', '$(echo x)', '${HOME}', '\\n', "\\'", '\\"', '#\'-"-`-',
];

/** Repeatable pseudo-random entries, so a failure can be run again. */
function randomEntries(count: number, ending: string[]): Entry[][] {
  let seed = 7;
  const pick = (n: number) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return Math.floor((seed / 2147483648) * n);
  };
  return Array.from({ length: count }, () =>
    Array.from({ length: 1 + pick(4) }, (_, i) => ({
      name: `K${i}`,
      value: Array.from({ length: pick(8) }, () => PIECES[pick(PIECES.length)]).join('') + ending[pick(ending.length)],
    })));
}

describe('formatEnv', () => {
  it('leaves a single-line value exactly as stored', () => {
    expect(formatEnv([{ name: 'A', value: `it's $x "y" \\` }, { name: 'B', value: '' }])).toBe(`A=it's $x "y" \\\nB=\n`);
    expect(formatEnv([])).toBe('');
  });

  it('single-quotes a multi-line value, or double-quotes one that contains a single quote', () => {
    expect(formatEnv([{ name: 'A', value: 'L1\n$x "y"' }])).toBe(`A='L1\n$x "y"'\n`);
    expect(formatEnv([{ name: 'A', value: `it's\n\\ " $ \`` }])).toBe('A="it\'s\n\\\\ \\" \\$ \\`"\n');
  });

  it.each<[string, Entry[]]>([
    ['a quote at the end of a line', [{ name: 'A', value: "x'\nEVIL=1" }]],
    ['a multi-line value ending in a backslash', [{ name: 'A', value: 'x\ny\\' }, { name: 'B', value: '\nEVIL=1\n' }]],
    ['a single-line value that opens a quote', [{ name: 'A', value: "'x" }, { name: 'B', value: 'y' }, { name: 'C', value: '\nEVIL=1\n' }]],
    ['a Unicode line separator', [{ name: 'A', value: 'x#\u2028EVIL=1' }]],
  ])('cannot be read as an extra assignment: %s', (_name, entries) => {
    expect(dotenvParse(formatEnv(entries))).toEqual(Object.fromEntries(entries.map((e) => [e.name, e.value])));
  });

  it('is not exact in dotenv for a double-quoted value with a backslash, as the README says', () => {
    const value = "it's\nC:\\new";
    expect(dotenvParse(formatEnv([{ name: 'A', value }]))).toEqual({ A: "it's\nC:\\\new" });
  });

  it('never yields a name that was not stored, for any mix of values', () => {
    for (const entries of randomEntries(20_000, [''])) {
      const names = entries.map((e) => e.name);
      const extra = Object.keys(dotenvParse(formatEnv(entries))).filter((name) => !names.includes(name));
      if (extra.length > 0) expect.fail(`${JSON.stringify(entries)} produced ${extra.join(',')}`);
    }
  });

  it('gives a shell the exact multi-line values and nothing else', () => {
    const dir = mkdtempSync(join(tmpdir(), 'sg-env-'));
    try {
      const cases = randomEntries(200, ['\n', '\nEVIL=1', '\n\\', '\r\n']);
      cases.forEach((entries, i) => writeFileSync(join(dir, String(i)), formatEnv(entries)));
      const script = `i=0; while [ $i -lt ${cases.length} ]; do (
        unset EVIL K0 K1 K2 K3; . "$0/$i"
        printf '%s\\0' "\${EVIL-unset}" "\${K0-unset}" "\${K1-unset}" "\${K2-unset}" "\${K3-unset}"
      ); i=$((i+1)); done`;
      const fields = execFileSync('sh', ['-c', script, dir], { encoding: 'utf8' }).split('\0');
      cases.forEach((entries, i) => {
        const expected = ['unset', ...[0, 1, 2, 3].map((k) => entries[k]?.value ?? 'unset')];
        expect(fields.slice(i * 5, i * 5 + 5)).toEqual(expected);
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
