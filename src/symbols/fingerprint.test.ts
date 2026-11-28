import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { diffPackageSymbols } from './fingerprint.js';

let root: string | null = null;

afterEach(async () => {
  if (root) await fs.rm(root, { recursive: true, force: true });
  root = null;
});

describe('diffPackageSymbols', () => {
  it('detects modified and removed functions', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-fingerprint-'));
    const before = path.join(root, 'before');
    const after = path.join(root, 'after');
    await fs.mkdir(before);
    await fs.mkdir(after);

    await fs.writeFile(
      path.join(before, 'index.js'),
      'function foo(a) { return a; }\nfunction bar() { return 1; }\nmodule.exports = { foo, bar };\n',
    );
    await fs.writeFile(
      path.join(after, 'index.js'),
      'function foo(a) { return a + 1; }\nmodule.exports = { foo };\n',
    );

    const symbols = await diffPackageSymbols(before, after);

    expect(symbols.find((symbol) => symbol.name === 'foo')?.change).toBe('modified');
    expect(symbols.find((symbol) => symbol.name === 'bar')?.change).toBe('removed');
  });
});
