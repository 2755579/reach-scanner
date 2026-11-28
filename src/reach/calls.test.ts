import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeCalls } from './calls.js';

let root: string | null = null;

afterEach(async () => {
  if (root) await fs.rm(root, { recursive: true, force: true });
  root = null;
});

describe('analyzeCalls', () => {
  it('detects named import calls', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-calls-'));
    await fs.writeFile(
      path.join(root, 'app.js'),
      "import { template } from 'lodash';\nexport const out = template('x')({});\n",
    );

    const result = await analyzeCalls(root, 'lodash', ['template', 'unset']);

    expect(result.functionReachability).toBe('reachable_function');
    expect(result.matchedSymbols).toContain('template');
    expect(result.evidence[0]).toContain('app.js');
  });

  it('detects namespace import calls', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-calls-'));
    await fs.writeFile(
      path.join(root, 'app.js'),
      "import * as _ from 'lodash';\nexport const out = _.unset({}, 'a.b');\n",
    );

    const result = await analyzeCalls(root, 'lodash', ['template', 'unset']);

    expect(result.functionReachability).toBe('reachable_function');
    expect(result.matchedSymbols).toContain('unset');
  });

  it('reports unknown when the package is used but the changed symbol is not called directly', async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'reach-calls-'));
    await fs.writeFile(
      path.join(root, 'app.js'),
      "import { get } from 'lodash';\nexport const out = get({ a: 1 }, 'a');\n",
    );

    const result = await analyzeCalls(root, 'lodash', ['template']);

    expect(result.functionReachability).toBe('unknown');
  });
});
