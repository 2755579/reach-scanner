import fs from 'node:fs/promises';
import path from 'node:path';
import { extractImportsFromSource, toPackageName } from '../graph/imports.js';
import type { DependencyInfo, Reachability } from '../types.js';

const MAX_PACKAGES = 2000;
const MAX_FILES_PER_PACKAGE = 500;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

export interface ReachabilityResult {
  status: Map<string, Reachability>;
  importedBy: Map<string, Set<string>>;
  warnings: string[];
}

async function readJson(file: string): Promise<Record<string, unknown> | null> {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function resolveEntry(pkgJson: Record<string, unknown>): string {
  const exportsField = pkgJson.exports as unknown;

  if (typeof exportsField === 'string') return exportsField;
  if (exportsField && typeof exportsField === 'object') {
    const root = (exportsField as Record<string, unknown>)['.'];
    if (typeof root === 'string') return root;
    if (root && typeof root === 'object') {
      const conditions = root as Record<string, unknown>;
      const candidate = conditions.import ?? conditions.require ?? conditions.default ?? conditions.node;
      if (typeof candidate === 'string') return candidate;
    }
    const first = Object.values(exportsField as Record<string, unknown>).find((v) => typeof v === 'string');
    if (typeof first === 'string') return first;
  }

  if (typeof pkgJson.module === 'string') return pkgJson.module;
  if (typeof pkgJson.main === 'string') return pkgJson.main;
  return 'index.js';
}

function keyOf(dep: DependencyInfo): string {
  return `${dep.name}@${dep.version}`;
}

async function resolveRelativeFile(baseDir: string, specifier: string): Promise<string | null> {
  const target = path.resolve(baseDir, specifier);
  const candidates = [
    target,
    `${target}.js`,
    `${target}.mjs`,
    `${target}.cjs`,
    `${target}.json`,
    path.join(target, 'index.js'),
    path.join(target, 'index.mjs'),
    path.join(target, 'index.cjs'),
  ];

  for (const candidate of candidates) {
    try {
      const stat = await fs.stat(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

async function collectPackageDependencies(
  dep: DependencyInfo,
  entryPath: string,
  warnings: string[],
): Promise<Set<string>> {
  const importedPackages = new Set<string>();
  const visited = new Set<string>();
  const queue: string[] = [entryPath];
  let parsedFiles = 0;

  while (queue.length > 0 && parsedFiles < MAX_FILES_PER_PACKAGE) {
    const file = queue.shift()!;
    if (visited.has(file)) continue;
    visited.add(file);
    parsedFiles++;

    if (path.extname(file) === '.json') continue;

    let source: string;
    try {
      const stat = await fs.stat(file);
      if (stat.size > MAX_FILE_BYTES) continue;
      source = await fs.readFile(file, 'utf8');
    } catch {
      continue;
    }

    const specifiers = await extractImportsFromSource(source);
    for (const specifier of specifiers) {
      if (specifier.startsWith('.')) {
        const resolved = await resolveRelativeFile(path.dirname(file), specifier);
        if (resolved && resolved.startsWith(dep.location + path.sep)) {
          queue.push(resolved);
        }
        continue;
      }

      const childName = toPackageName(specifier);
      if (childName) importedPackages.add(childName);
    }
  }

  if (parsedFiles >= MAX_FILES_PER_PACKAGE) {
    warnings.push(`Internal file limit reached for ${keyOf(dep)} (${MAX_FILES_PER_PACKAGE}); reachability may be incomplete.`);
  }

  return importedPackages;
}

export async function computePackageReachability(
  dependencies: DependencyInfo[],
  appImports: Map<string, Set<string>>,
): Promise<ReachabilityResult> {
  const warnings: string[] = [];
  const status = new Map<string, Reachability>();
  const importedBy = new Map<string, Set<string>>();
  const seen = new Set<string>();
  const queue: DependencyInfo[] = [];

  const byName = new Map<string, DependencyInfo[]>();
  for (const dep of dependencies) {
    if (!byName.has(dep.name)) byName.set(dep.name, []);
    byName.get(dep.name)!.push(dep);
  }
  for (const list of byName.values()) list.sort((a, b) => a.depth - b.depth);

  for (const [name, files] of appImports) {
    const candidates = byName.get(name);
    if (!candidates || candidates.length === 0) continue;

    const picked = candidates[0];
    const key = keyOf(picked);
    if (!importedBy.has(key)) importedBy.set(key, new Set());
    for (const file of files) importedBy.get(key)!.add(file);

    if (!seen.has(key)) {
      seen.add(key);
      queue.push(picked);
    }
  }

  let parsedPackages = 0;
  while (queue.length > 0 && parsedPackages < MAX_PACKAGES) {
    const dep = queue.shift()!;
    const key = keyOf(dep);
    status.set(key, 'reachable_package');
    parsedPackages++;

    if (!dep.location) continue;

    const pkgJson = await readJson(path.join(dep.location, 'package.json'));
    if (!pkgJson) {
      warnings.push(`Cannot read package.json for ${key}; not expanded further.`);
      continue;
    }

    const entryPath = await resolveRelativeFile(dep.location, resolveEntry(pkgJson));
    if (!entryPath) {
      warnings.push(`Cannot resolve entry file for ${key}; not expanded further.`);
      continue;
    }

    try {
      const stat = await fs.stat(entryPath);
      if (stat.size > MAX_FILE_BYTES) {
        warnings.push(`Entry file for ${key} exceeds ${MAX_FILE_BYTES} bytes; not expanded further.`);
        continue;
      }
    } catch {
      warnings.push(`Cannot read entry file for ${key}; not expanded further.`);
      continue;
    }

    const childNames = await collectPackageDependencies(dep, entryPath, warnings);
    for (const childName of childNames) {
      const children = byName.get(childName);
      if (!children || children.length === 0) continue;

      const child = children[0];
      const childKey = keyOf(child);
      if (childKey === key) continue;

      if (!importedBy.has(childKey)) importedBy.set(childKey, new Set());
      importedBy.get(childKey)!.add(key);

      if (!seen.has(childKey)) {
        seen.add(childKey);
        queue.push(child);
      }
    }
  }

  if (parsedPackages >= MAX_PACKAGES) {
    warnings.push(`Package expansion limit reached (${MAX_PACKAGES}); reachability may be incomplete.`);
  }

  for (const dep of dependencies) {
    const key = keyOf(dep);
    if (!status.has(key)) status.set(key, 'not_imported');
  }

  return { status, importedBy, warnings };
}
