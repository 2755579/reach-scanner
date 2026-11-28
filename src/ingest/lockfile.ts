import Arborist from '@npmcli/arborist';
import fs from 'node:fs';
import path from 'node:path';
import type { DependencyInfo } from '../types.js';

export interface LoadResult {
  dependencies: DependencyInfo[];
  lockfile: string;
  warnings: string[];
}

export async function loadDependencies(projectPath: string, includeDev = true): Promise<LoadResult> {
  const lockfile = path.join(projectPath, 'package-lock.json');
  if (!fs.existsSync(lockfile)) {
    throw new Error(`No package-lock.json found in ${projectPath}. Run "npm install" first.`);
  }

  const warnings: string[] = [];
  const arb = new Arborist({ path: projectPath });
  const tree = await arb.loadVirtual();
  const byKey = new Map<string, DependencyInfo>();

  for (const node of tree.inventory.values()) {
    if (node.isRoot || !node.name || !node.version) continue;
    if (!includeDev && node.dev) continue;

    const key = `${node.name}@${node.version}`;
    const existing = byKey.get(key);
    if (existing) {
      existing.dev = existing.dev && Boolean(node.dev);
      existing.optional = existing.optional && Boolean(node.optional);
      if (!existing.location) existing.location = node.realpath || node.path || '';
      continue;
    }

    byKey.set(key, {
      name: node.name,
      version: node.version,
      dev: Boolean(node.dev),
      optional: Boolean(node.optional),
      depth: node.depth ?? 0,
      location: node.realpath || node.path || '',
    });
  }

  const versionsByName = new Map<string, number>();
  for (const dep of byKey.values()) {
    versionsByName.set(dep.name, (versionsByName.get(dep.name) ?? 0) + 1);
  }
  for (const [name, count] of versionsByName) {
    if (count > 1) {
      warnings.push(`Multiple versions of "${name}" detected (${count}); reachability is evaluated per package name.`);
    }
  }

  return { dependencies: [...byKey.values()], lockfile, warnings };
}
