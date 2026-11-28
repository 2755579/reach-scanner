import { describe, expect, it } from 'vitest';
import { extractImportsFromSource, toPackageName } from './imports.js';

describe('toPackageName', () => {
  it('handles scoped packages and subpaths', () => {
    expect(toPackageName('@scope/pkg/sub')).toBe('@scope/pkg');
    expect(toPackageName('lodash/fp')).toBe('lodash');
  });

  it('ignores relative, builtin and protocol specifiers', () => {
    expect(toPackageName('./local')).toBeNull();
    expect(toPackageName('../parent')).toBeNull();
    expect(toPackageName('node:fs')).toBeNull();
    expect(toPackageName('fs')).toBeNull();
    expect(toPackageName('https://example.com/x.js')).toBeNull();
  });
});

describe('extractImportsFromSource', () => {
  it('extracts esm, cjs and dynamic imports', async () => {
    const source = [
      "import express from 'express';",
      "const _ = require('lodash');",
      "const lazy = await import('minimist');",
    ].join('\n');

    const found = await extractImportsFromSource(source);
    expect(found).toContain('express');
    expect(found).toContain('lodash');
    expect(found).toContain('minimist');
  });
});
