/**
 * Safe tarball extraction into a private temp directory.
 * Only regular files and directories are written; links, devices and oversized
 * archives are rejected. Nothing extracted is ever executed.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as tar from 'tar';
import { ScanError } from '../errors.js';

const MAX_ENTRIES = 20_000;
const MAX_EXTRACTED_BYTES = 300 * 1024 * 1024;

export interface Extracted {
  dir: string;
  skippedLinks: number;
  cleanup: () => Promise<void>;
}

/**
 * @param strip leading path components to drop. Registry and codeload archives always have one
 * wrapper directory (strip 1); user-supplied archives may not (strip 0).
 */
export async function extractTarball(tarball: Buffer, strip = 1): Promise<Extracted> {
  const base = await mkdtemp(path.join(os.tmpdir(), 'mcp-firewall-'));
  const cleanup = async (): Promise<void> => {
    await rm(base, { recursive: true, force: true });
  };
  try {
    const archive = path.join(base, 'target.tgz');
    const dir = path.join(base, 'src');
    await writeFile(archive, tarball);
    await mkdir(dir);
    let entries = 0;
    let bytes = 0;
    let skippedLinks = 0;
    let tooBig = false;
    await tar.x({
      file: archive,
      cwd: dir,
      strip,
      // Never restore ownership or special permission bits from an untrusted archive.
      preserveOwner: false,
      noChmod: true,
      filter: (_p, entry) => {
        const type = (entry as { type?: string }).type;
        if (type !== 'File' && type !== 'Directory' && type !== 'OldFile' && type !== 'ContiguousFile') {
          if (type === 'SymbolicLink' || type === 'Link') skippedLinks++;
          return false;
        }
        entries++;
        bytes += Number((entry as { size?: number }).size ?? 0);
        if (entries > MAX_ENTRIES || bytes > MAX_EXTRACTED_BYTES) {
          tooBig = true;
          return false;
        }
        return true;
      },
    });
    if (tooBig) throw new ScanError(`Archive exceeds extraction limits (${MAX_ENTRIES} entries / ${MAX_EXTRACTED_BYTES >> 20} MB).`);
    return { dir, skippedLinks, cleanup };
  } catch (err) {
    await cleanup();
    if (err instanceof ScanError) throw err;
    throw new ScanError(`Could not extract archive: ${(err as Error).message}`);
  }
}
