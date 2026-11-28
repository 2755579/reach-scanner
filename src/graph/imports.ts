import { builtinModules } from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
import { init, parse } from 'es-module-lexer';

const SOURCE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.cache',
  'vendor',
  '.turbo',
  '.reach-cache',
]);
const MAX_FILES = 20000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const BUILTINS = new Set(builtinModules.flatMap((name) => [name, `node:${name}`]));

let lexerReady: Promise<void> | null = null;

async function ensureLexer(): Promise<void> {
  if (!lexerReady) lexerReady = init();
  await lexerReady;
}

export function toPackageName(specifier: string): string | null {
  const spec = specifier.trim();
  if (!spec) return null;
  if (spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('#')) return null;
  if (BUILTINS.has(spec)) return null;
  if (spec.includes(':')) return null;

  const parts = spec.split('/');
  if (spec.startsWith('@')) {
    if (parts.length < 2 || !parts[1]) return null;
    return `${parts[0]}/${parts[1]}`;
  }
  return parts[0] || null;
}

export async function extractImportsFromSource(source: string): Promise<string[]> {
  await ensureLexer();
  const found = new Set<string>();

  try {
    const [imports] = parse(source);
    for (const item of imports) {
      const specifier = (item as { n?: string }).n;
      if (typeof specifier === 'string' && specifier) found.add(specifier);
    }
  } catch {
    // Fall through to regex-based extraction for malformed or non-ESM files.
  }

  const staticImportRe = /(?:import|export)\s+(?:[^'"]*?\s+from\s+)?(['"])([^'"]+)\1/g;
  let match: RegExpExecArray | null;
  while ((match = staticImportRe.exec(source)) !== null) found.add(match[2]);

  const requireRe = /require\s*\(\s*(['"])([^'"]+)\1\s*\)/g;
  while ((match = requireRe.exec(source)) !== null) found.add(match[2]);

  const dynamicImportRe = /import\s*\(\s*(['"])([^'"]+)\1\s*\)/g;
  while ((match = dynamicImportRe.exec(source)) !== null) found.add(match[2]);

  return [...found];
}

async function walkFiles(dir: string, files: string[], warnings: string[]): Promise<void> {
  if (files.length >= MAX_FILES) return;

  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (files.length >= MAX_FILES) break;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walkFiles(full, files, warnings);
    } else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name))) {
      files.push(full);
    }
  }

  if (files.length >= MAX_FILES && !warnings.some((w) => w.includes('file limit'))) {
    warnings.push(`Source file limit reached (${MAX_FILES}); reachability may be incomplete.`);
  }
}

export async function listSourceFiles(projectPath: string): Promise<{ files: string[]; warnings: string[] }> {
  const warnings: string[] = [];
  const files: string[] = [];
  await walkFiles(projectPath, files, warnings);
  return { files, warnings };
}

export interface ImportCollection {
  appImports: Map<string, Set<string>>;
  warnings: string[];
}

export async function collectAppImports(projectPath: string): Promise<ImportCollection> {
  const warnings: string[] = [];
  const files: string[] = [];
  await walkFiles(projectPath, files, warnings);

  const appImports = new Map<string, Set<string>>();
  for (const file of files) {
    const stat = await fs.stat(file);
    if (stat.size > MAX_FILE_BYTES) continue;

    const source = await fs.readFile(file, 'utf8');
    const specifiers = await extractImportsFromSource(source);
    const relative = path.relative(projectPath, file).replace(/\\/g, '/');

    for (const specifier of specifiers) {
      const pkg = toPackageName(specifier);
      if (!pkg) continue;
      if (!appImports.has(pkg)) appImports.set(pkg, new Set());
      appImports.get(pkg)!.add(relative);
    }
  }

  return { appImports, warnings };
}
