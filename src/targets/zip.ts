/**
 * Minimal, read-only ZIP reader. Entries are inflated in memory and turned into
 * ScanFiles directly; nothing is written to disk, so path traversal ("../", absolute
 * names) cannot escape anywhere. Encrypted entries, links and ZIP64 archives are
 * reported and skipped instead of being guessed at.
 */
import { inflateRawSync } from 'node:zlib';
import { ScanError } from '../errors.js';
import { LIMITS, makeFile } from '../files.js';
import type { ScanFile } from '../types.js';

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const MAX_ENTRIES = 20_000;
const MAX_TOTAL_BYTES = 300 * 1024 * 1024;
/** Entries larger than this are skipped (not inflated) and listed in the notes. */
const MAX_ENTRY_BYTES = 50 * 1024 * 1024;

export function isZip(head: Buffer): boolean {
  return head.length >= 4 && head.readUInt32LE(0) === LOCAL_SIG;
}

export function isTarLike(head: Buffer): boolean {
  if (head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b) return true; // gzip
  return head.length >= 262 && head.subarray(257, 262).toString('latin1') === 'ustar';
}

export interface ZipRead {
  files: ScanFile[];
  notes: string[];
}

function findEocd(buf: Buffer): number {
  const min = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) return i;
  }
  return -1;
}

/** Drops a single wrapper directory shared by every entry (as GitHub and most zip tools add). */
export function stripCommonRoot(paths: string[]): (p: string) => string {
  const firsts = new Set(paths.map((p) => (p.includes('/') ? p.split('/')[0] : '')));
  if (firsts.size !== 1) return (p) => p;
  const [root] = [...firsts];
  if (!root) return (p) => p;
  return (p) => p.slice(root.length + 1);
}

export function readZip(buf: Buffer): ZipRead {
  const eocd = findEocd(buf);
  if (eocd < 0) throw new ScanError('Not a valid ZIP archive (end of central directory not found).');
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (total === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    throw new ScanError('ZIP64 archives are not supported; unpack it yourself and scan the directory.');
  }
  if (total > MAX_ENTRIES) throw new ScanError(`Archive exceeds extraction limits (${MAX_ENTRIES} entries).`);
  if (cdOffset + cdSize > buf.length) throw new ScanError('ZIP central directory points outside the file (truncated or corrupt archive).');

  const notes: string[] = [];
  const raw: Array<{ name: string; data: Buffer }> = [];
  let encrypted = 0;
  let links = 0;
  let oversized = 0;
  let unsupported = 0;
  let inflated = 0;
  let p = cdOffset;
  for (let i = 0; i < total; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== CENTRAL_SIG) throw new ScanError('Corrupt ZIP central directory.');
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const madeBy = buf.readUInt16LE(p + 4) >> 8;
    const external = buf.readUInt32LE(p + 38);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8').replace(/\\/g, '/');
    p += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/')) continue; // directory
    const unixMode = madeBy === 3 ? external >>> 16 : 0;
    if ((unixMode & 0o170000) === 0o120000) {
      links++;
      continue;
    }
    if (flags & 0x1) {
      encrypted++;
      continue;
    }
    if (size > MAX_ENTRY_BYTES || compSize > MAX_ENTRY_BYTES) {
      oversized++;
      continue;
    }
    if (method !== 0 && method !== 8) {
      unsupported++;
      continue;
    }
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== LOCAL_SIG) throw new ScanError(`Corrupt ZIP entry: ${name}`);
    const start = localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    const body = buf.subarray(start, start + compSize);
    if (body.length !== compSize) throw new ScanError(`Truncated ZIP entry: ${name}`);
    let data: Buffer;
    try {
      data = method === 0 ? body : inflateRawSync(body, { maxOutputLength: MAX_ENTRY_BYTES });
    } catch {
      throw new ScanError(`Could not decompress ZIP entry: ${name}`);
    }
    inflated += data.length;
    if (inflated > MAX_TOTAL_BYTES) throw new ScanError(`Archive exceeds extraction limits (${MAX_TOTAL_BYTES >> 20} MB).`);
    raw.push({ name, data });
  }

  const clean = raw
    .map((e) => ({ ...e, name: e.name.split('/').filter((s) => s && s !== '.' && s !== '..').join('/') }))
    .filter((e) => e.name && !/(^|\/)(node_modules|\.git|__MACOSX)\//.test(`${e.name}/`) && !e.name.endsWith('.DS_Store'));
  const strip = stripCommonRoot(clean.map((e) => e.name));
  const files = clean.slice(0, LIMITS.maxFiles).map((e) => makeFile(strip(e.name), e.data));

  if (clean.length > LIMITS.maxFiles) notes.push(`Scan limit reached (${LIMITS.maxFiles} files); remaining files were NOT analysed.`);
  if (links) notes.push(`${links} symbolic link(s) in the archive were not followed.`);
  if (encrypted) notes.push(`${encrypted} encrypted entr(y/ies) could NOT be analysed.`);
  if (oversized) notes.push(`${oversized} entr(y/ies) larger than ${MAX_ENTRY_BYTES >> 20} MB were NOT analysed.`);
  if (unsupported) notes.push(`${unsupported} entr(y/ies) use an unsupported compression method and were NOT analysed.`);
  return { files, notes };
}
