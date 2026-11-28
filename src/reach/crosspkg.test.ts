import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeCrossPackage } from './crosspkg.js';

let root: string | null = null;

afterEach(async () => {
  if (root) await fs.rm(root, { recursive: true, force: true });
  root = null;
});

async function writePackage(dir: string, name: string, source: string): Promise<void> {
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(
    path.join(dir, 'package.json'),
    JSON.stringify({ name, version: '1.0.0', main: 'index.js' }),
  );
  await fs.writeFile(path.join(dir, 'index.js'), source);
}

describe('analyzeCrossPackage', () => {
  it('finds a path from app call through pkg-a into pkg-b', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-crosspkg-'));
    const pkgA = path.join(root, 'pkg-a');
    const pkgB = path.join(root, 'pkg-b');

    await writePackage(
      pkgB,
      'pkg-b',
      'function vulnerable() { return 1; }\nmodule.exports = { vulnerable };\n',
    );
    await writePackage(
      pkgA,
      'pkg-a',
      "const b = require('pkg-b');\nfunction run() { return b.vulnerable(); }\nmodule.exports = { run };\n",
    );

    const result = await analyzeCrossPackage(
      new Map([['pkg-a', new Set(['run'])]]),
      'pkg-b',
      new Set(['vulnerable']),
      async (pkg) => {
        if (pkg === 'pkg-a') return pkgA;
        if (pkg === 'pkg-b') return pkgB;
        return null;
      },
    );

    expect(result.reachable).toBe(true);
    expect(result.evidence.join(' ')).toContain('pkg-b.vulnerable');
  });

  it('finds an internal vulnerable function called by an exported function', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-crosspkg-'));
    const pkgB = path.join(root, 'pkg-b');

    await writePackage(
      pkgB,
      'pkg-b',
      [
        'function internalVulnerable() { return 1; }',
        'function run() { return internalVulnerable(); }',
        'module.exports = { run };',
        '',
      ].join('\n'),
    );

    const result = await analyzeCrossPackage(
      new Map([['pkg-b', new Set(['run'])]]),
      'pkg-b',
      new Set(['internalVulnerable']),
      async (pkg) => (pkg === 'pkg-b' ? pkgB : null),
    );

    expect(result.reachable).toBe(true);
    expect(result.evidence.join(' ')).toContain('internalVulnerable');
  });

  it('does not claim reachability for an unrelated symbol', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-crosspkg-'));
    const pkgA = path.join(root, 'pkg-a');
    const pkgB = path.join(root, 'pkg-b');

    await writePackage(
      pkgB,
      'pkg-b',
      'function vulnerable() { return 1; }\nmodule.exports = { vulnerable };\n',
    );
    await writePackage(
      pkgA,
      'pkg-a',
      "const b = require('pkg-b');\nfunction run() { return b.vulnerable(); }\nmodule.exports = { run };\n",
    );

    const result = await analyzeCrossPackage(
      new Map([['pkg-a', new Set(['run'])]]),
      'pkg-b',
      new Set(['unrelated']),
      async (pkg) => {
        if (pkg === 'pkg-a') return pkgA;
        if (pkg === 'pkg-b') return pkgB;
        return null;
      },
    );

    expect(result.reachable).toBe(false);
  });
});
