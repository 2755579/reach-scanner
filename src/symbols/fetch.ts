import fs from 'node:fs/promises';
import path from 'node:path';
import pacote from 'pacote';
import semver from 'semver';

const MAX_UNPACKED_BYTES = 50 * 1024 * 1024;

function sanitize(name: string): string {
  return name.replace(/^@/, '').replace(/[\\/]/g, '__');
}

export async function extractPackage(
  name: string,
  version: string,
  cacheRoot: string,
): Promise<string> {
  const destination = path.join(cacheRoot, 'pkgs', sanitize(name), version);

  try {
    await fs.access(path.join(destination, 'package.json'));
    return destination;
  } catch {
    // Not cached yet.
  }

  await fs.mkdir(destination, { recursive: true });
  const manifest = await pacote.manifest(`${name}@${version}`);
  const unpackedSize = manifest.dist?.unpackedSize ?? 0;
  if (unpackedSize > MAX_UNPACKED_BYTES) {
    throw new Error(
      `${name}@${version} is too large to analyze (${Math.round(unpackedSize / 1024 / 1024)} MB)`,
    );
  }

  await pacote.extract(`${name}@${version}`, destination);
  return destination;
}

export function pickFixedVersion(current: string, fixedVersions: string[]): string | null {
  const candidates = fixedVersions.filter(
    (version) => semver.valid(version) !== null && semver.gt(version, current),
  );
  if (candidates.length === 0) return null;

  const sameMajor = candidates.filter(
    (version) => semver.major(version) === semver.major(current),
  );
  const pool = (sameMajor.length > 0 ? sameMajor : candidates).sort(semver.compare);
  return pool[0];
}
