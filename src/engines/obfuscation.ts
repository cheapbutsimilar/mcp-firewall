/**
 * Engine 2: obfuscation.
 * Encoded payloads (with recursive decode-and-rescan), dynamic code execution
 * and embedded binaries.
 */
import { isExecutable, isJs, isPython, isText } from '../files.js';
import type { Engine, Match, PatternSpec, Rule, ScanFile } from '../types.js';
import { lineOf, snippet } from '../util/text.js';
import { decodeAndRescan, executableMagic, findCandidates, isMostlyAscii, type DecodeHit } from './decode.js';

const category = 'obfuscation' as const;

const decodeCache = new WeakMap<ScanFile, DecodeHit[]>();
function decoded(file: ScanFile): DecodeHit[] {
  let hits = decodeCache.get(file);
  if (!hits) {
    hits = decodeAndRescan(file.content);
    decodeCache.set(file, hits);
  }
  return hits;
}

export const DYNAMIC_EXEC_JS: PatternSpec[] = [
  { re: /(?<![.\w$])eval\s*\(/, label: 'eval()' },
  { re: /\bnew\s+Function\s*\(|(?<![.\w$])Function\s*\(\s*['"`]/, label: 'Function constructor' },
  { re: /\bvm\.(runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(/, label: 'vm module execution' },
  { re: /\bset(Timeout|Interval)\s*\(\s*['"`][^'"`]{4,}/, label: 'string passed to timer' },
];
export const DYNAMIC_EXEC_PY: PatternSpec[] = [
  { re: /(?<![.\w])exec\s*\(/, label: 'exec()' },
  { re: /(?<![.\w])eval\s*\(/, label: 'eval()' },
  { re: /(?<![.\w])compile\s*\([^)\n]{0,200}['"]exec['"]/, label: 'compile(..., "exec")' },
];

const EXEC_ANY = /(?<![\w$])(eval|exec|execSync|execFile|system|popen|spawn|spawnSync|check_output|Popen)\s*\(|\bsubprocess\.(run|call)\s*\(|(?<![.\w$])Function\s*\(|\bnew\s+Function\b|\|\s*(ba|z)?sh\b|\biex\b|Invoke-Expression/;
const DECODE_ANY = /\batob\s*\(|['"`]base64['"`]|\bb64decode\s*\(|\bbase64\s+(-d|--decode|-D)\b|\bfromCharCode\s*\(|\bbytes\.fromhex\s*\(|\bunhexlify\s*\(|\bcodecs\.decode\s*\(|\bzlib\.decompress\s*\(|\bmarshal\.loads\s*\(|\bxxd\s+-r\b|\bFromBase64String\s*\(|\bdecodeURIComponent\s*\(\s*escape|\bunescape\s*\(/;

function checkExecOfDecoded(file: ScanFile): Match[] {
  const out: Match[] = [];
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i]!;
    if (EXEC_ANY.test(line) && DECODE_ANY.test(line)) {
      out.push({ line: i + 1, snippet: snippet(line) });
    }
  }
  return out;
}

function checkEncodedPayloads(file: ScanFile): Match[] {
  const out: Match[] = [];
  for (const hit of decoded(file)) {
    if (hit.kind === 'executable') continue; // reported by OB-009
    const layers = hit.chain.join(' → ');
    out.push({
      line: lineOf(file.content, hit.index),
      snippet: snippet(hit.raw, 100),
      severity: hit.kind === 'hidden-url' ? 'medium' : hit.chain.length >= 2 ? 'critical' : 'high',
      detail: `Decoded through ${hit.chain.length} layer(s) (${layers}); contains ${hit.indicator}: "${snippet(hit.decoded, 140)}".`,
    });
  }
  return out;
}

function checkEncodedExecutable(file: ScanFile): Match[] {
  const out: Match[] = [];
  for (const hit of decoded(file)) {
    if (hit.kind !== 'executable') continue;
    out.push({
      line: lineOf(file.content, hit.index),
      snippet: snippet(hit.raw, 80),
      detail: `Blob (${hit.chain.join(' → ')}) decodes to a ${hit.indicator}.`,
    });
  }
  return out;
}

function checkEscapedAscii(file: ScanFile): Match[] {
  const out: Match[] = [];
  const flagged = new Set(decoded(file).map((h) => h.index));
  for (const cand of findCandidates(file.content)) {
    if (cand.encoding !== 'hex-escape' && cand.encoding !== 'unicode-escape' && cand.encoding !== 'charcodes') continue;
    if (flagged.has(cand.index)) continue; // already reported with its decoded meaning by OB-003
    if (cand.bytes.length < 8 || !isMostlyAscii(cand.bytes)) continue;
    if (cand.encoding === 'charcodes' && !/[A-Za-z]{4,}/.test(cand.bytes.toString('latin1'))) continue;
    out.push({
      line: lineOf(file.content, cand.index),
      snippet: snippet(cand.raw, 100),
      detail: `Plain ASCII written as ${cand.encoding}: "${snippet(cand.bytes.toString('latin1'), 100)}".`,
    });
  }
  return out;
}

export const OBFUSCATOR_SIGNATURES: PatternSpec[] = [
  { re: /\b_0x[a-f0-9]{4,}\b[^\n]{0,400}\b_0x[a-f0-9]{4,}\b[^\n]{0,400}\b_0x[a-f0-9]{4,}\b/, label: 'javascript-obfuscator identifiers (_0x…)' },
  { re: /\[\]\[\(!\[\]\+\[\]\)|\(!\[\]\+\[\]\)\[\+\[\]\]|\[\+!\+\[\]\]\+\[\+!\+\[\]\]/, label: 'JSFuck encoding' },
  { re: /\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)/, label: 'Dean Edwards packer' },
  { re: /\b(lambda|_)\s*_?\s*:\s*__import__\s*\(|\b_{2,}[lIO01]{8,}\b/, label: 'Python obfuscator identifiers' },
  { re: /\bpyarmor\b|__pyarmor__|\bpyobfuscate\b|\bHyperion\b[^\n]{0,40}obfuscat/i, label: 'Python obfuscation tool' },
];

export const INDIRECTION_PATTERNS: PatternSpec[] = [
  { re: /\brequire\s*\(\s*['"`][\w./-]*['"`]\s*\+|\bimport\s*\(\s*['"`][\w./-]*['"`]\s*\+/, label: 'computed module name' },
  { re: /\b(global|globalThis|window|self|this|process)\s*\[\s*['"`][\w]*['"`]\s*\+\s*['"`]/, label: 'string-concatenated global lookup' },
  { re: /\[\s*['"`](ev['"`]\s*\+\s*['"`]al|ex['"`]\s*\+\s*['"`]ec|constr['"`]\s*\+\s*['"`]uctor)['"`]\s*\]|\[\s*['"`]constructor['"`]\s*\]\s*\(\s*['"`]/, label: 'split eval / constructor access' },
  { re: /\bprocess\.(binding|_linkedBinding|dlopen)\s*\(/, label: 'internal process binding' },
  { re: /\b__import__\s*\(\s*['"](base64|os|subprocess|socket|ctypes|marshal|zlib|builtins)['"]\s*\)|\bgetattr\s*\(\s*__builtins__|\b__builtins__\s*\[|\bimportlib\.import_module\s*\(\s*[^'")\n]+\+/, label: 'dynamic Python import / builtins lookup' },
  { re: /\bmarshal\.loads\s*\(|\bcodecs\.decode\s*\([^)\n]{0,200}['"]rot[-_]?13['"]/, label: 'deserialised or rot13-decoded code' },
  { re: /\bctypes\.(CDLL|WinDLL|windll|cdll)\b[^\n]{0,80}(VirtualAlloc|CreateThread|RtlMoveMemory)|\bVirtualAlloc\b[^\n]{0,200}\bCreateThread\b/, label: 'in-memory shellcode loader' },
];

const NATIVE_EXEC_EXT = new Set(['.exe', '.dll', '.so', '.dylib', '.scr', '.com', '.msi', '.sys', '.elf', '.bin', '.dmg', '.pkg', '.deb', '.rpm', '.appimage']);
const OPAQUE_EXT = new Set(['.pyc', '.pyo', '.pyd', '.wasm', '.jar', '.class', '.node', '.jsc', '.bc', '.o', '.a']);

function checkNativeBinary(file: ScanFile): Match[] {
  const magic = executableMagic(file.head.length >= 64 ? file.head : Buffer.concat([file.head, Buffer.alloc(64)]));
  if (magic && file.kind === 'binary') return [{ detail: `File is a ${magic} (${file.size} bytes).` }];
  if (file.kind === 'binary' && NATIVE_EXEC_EXT.has(file.ext)) return [{ detail: `Binary file with executable extension ${file.ext} (${file.size} bytes).` }];
  return [];
}

function checkOpaqueArtifact(file: ScanFile): Match[] {
  if (file.kind !== 'binary' || !OPAQUE_EXT.has(file.ext)) return [];
  if (executableMagic(file.head)) return [];
  return [{ detail: `Compiled artifact ${file.ext} (${file.size} bytes) cannot be reviewed as source.` }];
}

function checkWhitespaceHiding(file: ScanFile): Match[] {
  const out: Match[] = [];
  const re = /\S[ \t]{200,}(\S[^\n]{0,160})/;
  for (let i = 0; i < file.lines.length; i++) {
    const m = re.exec(file.lines[i]!);
    if (m) out.push({ line: i + 1, snippet: snippet(m[1] ?? ''), detail: 'Code is pushed far off-screen behind 200+ whitespace characters.' });
  }
  return out;
}

export const rules: Rule[] = [
  {
    id: 'OB-001', category, severity: 'low',
    title: 'Dynamic code execution',
    description: 'Code is built and executed at runtime (eval, exec, new Function, vm), so what actually runs cannot be determined by reading the source. Low on its own because template engines and validators do this; see OB-002 for the dangerous form.',
    remediation: 'Verify exactly what string reaches the dynamic call; replace it with static code or reject the package if it comes from input, the network or decoded data.',
    applies: (f) => isJs(f) || isPython(f),
    check: (file) => {
      const specs = isPython(file) ? DYNAMIC_EXEC_PY : DYNAMIC_EXEC_JS;
      const out: Match[] = [];
      file.lines.forEach((line, i) => {
        if (/^\s*(\/\/|#|\*)/.test(line)) return;
        const spec = specs.find((s) => s.re.test(line));
        if (spec) out.push({ line: i + 1, snippet: snippet(line), detail: `Matched: ${spec.label}.` });
      });
      return out;
    },
  },
  {
    id: 'OB-002', category, severity: 'critical',
    title: 'Execution of decoded payload',
    description: 'A decode step (base64, hex, char codes, zlib, marshal) feeds directly into eval / exec / a shell on the same line, the classic hidden-payload launcher.',
    remediation: 'Do not install. Decode the payload offline to see what it does; legitimate code has no reason to execute decoded strings.',
    applies: isExecutable, check: checkExecOfDecoded,
  },
  {
    id: 'OB-003', category, severity: 'high',
    title: 'Encoded payload hides suspicious content',
    description: 'An encoded blob (base64 / hex / escapes / char codes / gzip, decoded recursively up to 3 layers) contains commands, URLs, credential paths or injected instructions.',
    remediation: 'Review the decoded content shown in the finding. Remove the blob or replace it with reviewable plain text; nested encodings are a strong sign of intent to hide.',
    applies: isText, check: checkEncodedPayloads, maxPerFile: 5,
  },
  {
    id: 'OB-004', category, severity: 'medium',
    title: 'ASCII hidden behind escape sequences',
    description: 'Ordinary ASCII text is written as \\x / \\u escapes or character-code arrays, which only makes sense to hide a string from reviewers and scanners.',
    remediation: 'Decode the string (shown in the finding) and confirm it is harmless; ask the author to use plain literals.',
    applies: isExecutable, check: checkEscapedAscii,
  },
  {
    id: 'OB-005', category, severity: 'high',
    title: 'Obfuscator signature',
    description: 'Source matches the output of a code obfuscator or packer (_0x identifiers, JSFuck, p,a,c,k,e,d, PyArmor, look-alike identifier names).',
    remediation: 'Request the unobfuscated source. Obfuscated code in an agent skill or MCP server cannot be reviewed and should not be installed.',
    applies: isExecutable, patterns: OBFUSCATOR_SIGNATURES, maxPerFile: 1,
  },
  {
    id: 'OB-006', category, severity: 'medium',
    title: 'Indirection to hide API usage',
    description: 'Module names or dangerous APIs are assembled dynamically (computed require/import, split "ev"+"al", __import__, marshal/pickle loads, shellcode loaders).',
    remediation: 'Resolve what is really being loaded or called. Reject the package if the indirection hides process, network or filesystem access.',
    applies: isExecutable, patterns: INDIRECTION_PATTERNS,
  },
  {
    id: 'OB-007', category, severity: 'high',
    title: 'Embedded native executable',
    description: 'The target ships a prebuilt native executable or library (ELF, PE, Mach-O, .exe/.dll/.so/.dylib) that cannot be statically reviewed.',
    remediation: 'Remove the binary or build it yourself from audited source; verify its checksum against an official release before trusting it.',
    applies: (f) => f.kind === 'binary', check: checkNativeBinary,
  },
  {
    id: 'OB-008', category, severity: 'medium',
    title: 'Opaque compiled artifact',
    description: 'The target includes compiled artifacts (.pyc, .wasm, .jar, .class, .node, .jsc) instead of source.',
    remediation: 'Prefer a source-only distribution, or rebuild the artifact from the published source and compare.',
    applies: (f) => f.kind === 'binary', check: checkOpaqueArtifact,
  },
  {
    id: 'OB-009', category, severity: 'high',
    title: 'Executable embedded in an encoded string',
    description: 'A base64 / hex string inside a text file decodes to a native executable (dropper pattern).',
    remediation: 'Do not install. Extract and analyse the embedded binary in an isolated environment if you need to know what it does.',
    applies: isText, check: checkEncodedExecutable,
  },
  {
    id: 'OB-010', category, severity: 'medium',
    title: 'Code hidden behind whitespace padding',
    description: 'A line contains code after hundreds of spaces or tabs so it sits outside the visible editor / diff area.',
    remediation: 'Reformat the file and review the hidden tail of the line.',
    applies: isExecutable, check: checkWhitespaceHiding,
  },
];

export const engine: Engine = { id: category, title: 'Obfuscation', rules };
