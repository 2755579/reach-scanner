import fs from 'node:fs/promises';
import type { ScanReport } from '../types.js';

export async function writeJsonReport(report: ScanReport, outPath?: string): Promise<void> {
  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (outPath) {
    await fs.writeFile(outPath, json, 'utf8');
  } else {
    process.stdout.write(json);
  }
}
