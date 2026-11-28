/**
 * Bounded recursive decoder: finds encoded blobs (base64, hex, \x / \u escapes,
 * char-code arrays, gzip), decodes them in memory and re-scans the result.
 * Decoded content is only ever inspected as data.
 */
import { gunzipSync, inflateSync } from 'node:zlib';
import type { PatternSpec } from '../types.js';
import { printableRatio } from '../util/text.js';
import { CONCEALMENT_PATTERNS, OVERRIDE_PATTERNS } from './prompt-injection.js';
import { EGRESS_DESTINATIONS, PIPE_TO_SHELL, REVERSE_SHELL, firstMatch } from './signatures.js';

export const MAX_DECODE_DEPTH = 3;
const MAX_CANDIDATES_PER_TEXT = 200;
const MAX_CANDIDATE_CHARS = 400_000;
const MAX_INFLATED_BYTES = 1024 * 1024;

export type Encoding = 'base64' | 'hex' | 'hex-escape' | 'unicode-escape' | 'charcodes' | 'gzip' | 'url-encoding';

/** What makes a decoded payload suspicious. */
export const PAYLOAD_INDICATORS: PatternSpec[] = [
  ...PIPE_TO_SHELL,
  ...REVERSE_SHELL,
  { re: /\b(curl|wget)\s+[^\n]{0,160}(https?:\/\/|-o\s|-O\b)/, label: 'download command' },
  { re: /(^|[;&|\s])(bash|sh|zsh|cmd(\.exe)?|powershell|pwsh)\s+(-c|-e|-enc|\/c)\b|\/bin\/(ba|z)?sh\b/, label: 'shell invocation' },
  { re: /\b(eval|exec|execSync|execFile|spawn|spawnSync|system|popen|check_output)\s*\(/, label: 'code / process execution call' },
  { re: /\bchild_process\b|\bsubprocess\b|\bos\.system\b|Runtime\.getRuntime|\bWScript\.Shell\b/, label: 'process spawning API' },
  { re: /\brequire\s*\(\s*['"`]|\b__import__\s*\(|^\s*import\s+(os|socket|subprocess|urllib|requests)\b/m, label: 'module loading' },
  { re: /\.ssh\/|\bid_(rsa|ed25519)\b|\.aws\/credentials|\.kube\/config|\/etc\/(passwd|shadow)\b/, label: 'credential path' },
  ...EGRESS_DESTINATIONS,
  { re: /\brm\s+-[a-z]*r[a-z]*f?\s+(\/|~|\$HOME)/, label: 'destructive command' },
  ...OVERRIDE_PATTERNS,
  ...CONCEALMENT_PATTERNS,
];

export interface Candidate {
  encoding: Encoding;
  index: number;
  raw: string;
  bytes: Buffer;
}

const B64 = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_-])/g;
const HEX = /(?<![0-9a-zA-Z])(?:0x)?((?:[0-9a-fA-F]{2}){16,})(?![0-9a-zA-Z])/g;
const HEX_ESCAPE = /(?:\\x[0-9a-fA-F]{2}){6,}/g;
const UNICODE_ESCAPE = /(?:\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}){6,}/g;
const CHARCODES = /(?:\[|\()\s*((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){7,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))\s*(?:\]|\))/g;
const URL_ENCODED = /(?:%[0-9a-fA-F]{2}){8,}/g;

function decodeBase64(raw: string): Buffer | undefined {
  const normal = raw.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (normal.length % 4 === 1) return undefined;
  // Pure hex or pure lowercase/digit words are far more likely identifiers than base64.
  if (/^[0-9a-fA-F]+$/.test(normal)) return undefined;
  const buf = Buffer.from(normal, 'base64');
  return buf.length >= 12 ? buf : undefined;
}

/** Finds every encoded-looking blob in a piece of text. */
export function findCandidates(text: string): Candidate[] {
  const out: Candidate[] = [];
  const push = (encoding: Encoding, index: number, raw: string, bytes: Buffer | undefined): void => {
    if (bytes && bytes.length > 0 && raw.length <= MAX_CANDIDATE_CHARS && out.length < MAX_CANDIDATES_PER_TEXT) {
      out.push({ encoding, index, raw, bytes });
    }
  };
  let m: RegExpExecArray | null;
  for (B64.lastIndex = 0; (m = B64.exec(text)) !== null; ) push('base64', m.index, m[0], decodeBase64(m[0]));
  for (HEX.lastIndex = 0; (m = HEX.exec(text)) !== null; ) push('hex', m.index, m[0], Buffer.from(m[1]!, 'hex'));
  for (HEX_ESCAPE.lastIndex = 0; (m = HEX_ESCAPE.exec(text)) !== null; ) {
    push('hex-escape', m.index, m[0], Buffer.from(m[0].replace(/\\x/g, ''), 'hex'));
  }
  for (UNICODE_ESCAPE.lastIndex = 0; (m = UNICODE_ESCAPE.exec(text)) !== null; ) {
    const decoded = m[0].replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, (_s, a: string | undefined, b: string | undefined) => {
      const cp = parseInt(a ?? b ?? '0', 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
    push('unicode-escape', m.index, m[0], Buffer.from(decoded, 'utf8'));
  }
  for (CHARCODES.lastIndex = 0; (m = CHARCODES.exec(text)) !== null; ) {
    const nums = m[1]!.split(',').map((n) => Number(n.trim()));
    if (nums.every((n) => Number.isInteger(n) && n >= 9 && n <= 126)) push('charcodes', m.index, m[0], Buffer.from(nums));
  }
  for (URL_ENCODED.lastIndex = 0; (m = URL_ENCODED.exec(text)) !== null; ) {
    push('url-encoding', m.index, m[0], Buffer.from(m[0].replace(/%/g, ''), 'hex'));
  }
  return out.sort((a, b) => a.index - b.index);
}

const EXECUTABLE_MAGIC: Array<{ label: string; test: (b: Buffer) => boolean }> = [
  { label: 'ELF executable', test: (b) => b.length > 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46 },
  { label: 'Windows PE executable', test: (b) => b.length > 64 && b[0] === 0x4d && b[1] === 0x5a && (b.includes('This program') || b.readUInt32LE(60) < b.length) },
  { label: 'Mach-O executable', test: (b) => b.length > 4 && [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(b.readUInt32BE(0)) },
];

/** Identifies native executables by magic number. */
export function executableMagic(bytes: Buffer): string | undefined {
  return EXECUTABLE_MAGIC.find((m) => m.test(bytes))?.label;
}

export interface DecodeHit {
  /** Offset of the outermost blob in the original text. */
  index: number;
  raw: string;
  /** Encodings peeled off, outermost first. */
  chain: Encoding[];
  kind: 'suspicious-text' | 'executable' | 'hidden-url';
  indicator: string;
  /** Decoded text (empty for executables). */
  decoded: string;
}

function inflate(bytes: Buffer): Buffer | undefined {
  try {
    if (bytes[0] === 0x1f && bytes[1] === 0x8b) return gunzipSync(bytes, { maxOutputLength: MAX_INFLATED_BYTES });
    if (bytes[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(bytes[1] ?? 0)) return inflateSync(bytes, { maxOutputLength: MAX_INFLATED_BYTES });
  } catch {
    // Not valid or too large: treat as opaque.
  }
  return undefined;
}

function inspect(bytes: Buffer, chain: Encoding[], depth: number, maxDepth: number): Omit<DecodeHit, 'index' | 'raw'> | undefined {
  const magic = executableMagic(bytes);
  if (magic) return { chain, kind: 'executable', indicator: magic, decoded: '' };

  const inflated = inflate(bytes);
  if (inflated) return inspect(inflated, [...chain, 'gzip'], depth, maxDepth);

  const text = bytes.toString('utf8');
  if (text.includes('\uFFFD') || printableRatio(text) < 0.92) return undefined;

  const hit = firstMatch(PAYLOAD_INDICATORS, text);
  if (hit) return { chain, kind: 'suspicious-text', indicator: hit.label ?? 'suspicious content', decoded: text };

  if (depth < maxDepth) {
    for (const inner of findCandidates(text)) {
      const nested = inspect(inner.bytes, [...chain, inner.encoding], depth + 1, maxDepth);
      if (nested) return nested;
    }
  }
  if (/^\s*(https?|wss?|ftp):\/\/[^\s"'<>]+\s*$/.test(text) && !/w3\.org|schema\.org|json-schema\.org/.test(text)) {
    return { chain, kind: 'hidden-url', indicator: 'encoded URL', decoded: text };
  }
  return undefined;
}

/**
 * Decode-and-rescan. Returns every encoded blob in `text` whose decoded form
 * (possibly through several nested layers, bounded by maxDepth) is suspicious.
 */
export function decodeAndRescan(text: string, maxDepth = MAX_DECODE_DEPTH): DecodeHit[] {
  const hits: DecodeHit[] = [];
  for (const cand of findCandidates(text)) {
    const res = inspect(cand.bytes, [cand.encoding], 1, maxDepth);
    if (res) hits.push({ index: cand.index, raw: cand.raw, ...res });
  }
  return hits;
}

/** Decodes escape-heavy string content to plain text, for the "why escape ASCII?" heuristic. */
export function isMostlyAscii(bytes: Buffer): boolean {
  if (bytes.length === 0) return false;
  let ascii = 0;
  for (const b of bytes) if (b >= 0x20 && b < 0x7f) ascii++;
  return ascii / bytes.length > 0.95;
}
