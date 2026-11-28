import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import ts from 'typescript';
import type { VulnerableSymbol } from '../types.js';

const SOURCE_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.ts', '.tsx', '.jsx']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'test', 'tests', '__tests__', 'spec', 'dist', 'build']);
const MAX_FILES = 2000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

interface Fingerprint {
  name: string;
  file: string;
  hash: string;
}

function hash(text: string): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(normalized).digest('hex');
}

function scriptKind(file: string): ts.ScriptKind {
  const ext = path.extname(file);
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.ts') return ts.ScriptKind.TS;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

function collectFunctions(fileName: string, source: string): Fingerprint[] {
  const sourceFile = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, scriptKind(fileName));
  const results: Fingerprint[] = [];

  const add = (name: string, text: string) => {
    if (!name || name.length > 100) return;
    results.push({ name, file: fileName, hash: hash(text) });
  };

  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      add(node.name.text, node.getText(sourceFile));
    } else if (
      ts.isVariableDeclaration(node) &&
      node.name &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      add(node.name.getText(sourceFile), node.initializer.getText(sourceFile));
    } else if (ts.isMethodDeclaration(node) && node.name) {
      add(node.name.getText(sourceFile), node.getText(sourceFile));
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return results;
}

async function walk(dir: string, files: string[]): Promise<void> {
  if (files.length >= MAX_FILES) return;

  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (files.length >= MAX_FILES) break;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walk(path.join(dir, entry.name), files);
      continue;
    }
    if (!entry.isFile()) continue;

    const ext = path.extname(entry.name);
    if (!SOURCE_EXTENSIONS.has(ext) || entry.name.endsWith('.min.js')) continue;
    files.push(path.join(dir, entry.name));
  }
}

async function fingerprint(dir: string): Promise<Map<string, Fingerprint>> {
  const files: string[] = [];
  await walk(dir, files);

  const map = new Map<string, Fingerprint>();
  for (const file of files) {
    const stat = await fs.stat(file);
    if (stat.size > MAX_FILE_BYTES) continue;

    const relative = path.relative(dir, file).replace(/\\/g, '/');
    const source = await fs.readFile(file, 'utf8');
    for (const fn of collectFunctions(relative, source)) {
      const key = `${fn.file}::${fn.name}`;
      if (!map.has(key)) map.set(key, fn);
    }
  }
  return map;
}

export async function diffPackageSymbols(
  vulnerableDir: string,
  fixedDir: string,
): Promise<VulnerableSymbol[]> {
  const before = await fingerprint(vulnerableDir);
  const after = await fingerprint(fixedDir);
  const byName = new Map<string, VulnerableSymbol>();

  for (const [key, fn] of before) {
    const next = after.get(key);
    if (!next) {
      byName.set(fn.name, { name: fn.name, file: fn.file, change: 'removed' });
    } else if (next.hash !== fn.hash) {
      byName.set(fn.name, { name: fn.name, file: fn.file, change: 'modified' });
    }
  }

  return [...byName.values()].slice(0, 50);
}
