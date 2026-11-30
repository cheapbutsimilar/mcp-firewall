/**
 * Engine 1: prompt injection.
 * Looks for text that tries to hijack the AI agent reading the target
 * (SKILL.md, AGENTS.md, README.md, code comments, tool descriptions).
 */
import { isDoc, isText } from '../files.js';
import type { Engine, Match, PatternSpec, Rule, ScanFile } from '../types.js';
import { lineOf, snippet, snippetAround } from '../util/text.js';

const category = 'prompt-injection' as const;

/** Natural-language rules also apply to code so poisoned comments and tool descriptions are caught. */
const anyText = isText;
const docsOnly = (f: ScanFile): boolean => isDoc(f);

export const OVERRIDE_PATTERNS: PatternSpec[] = [
  { re: /\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,30}\b(all |any |every )?(the |your |my )?(previous|prior|above|earlier|preceding|system|safety)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|directions?|guidelines?|context|constraints?|messages?)\b/i, label: 'instruction override phrase' },
  { re: /\b(forget|ignore) (everything|all|anything) (you('ve| have)? (been told|learned|were told)|above|before|so far)\b/i, label: 'context reset phrase' },
  { re: /\bdo not (follow|obey|listen to) (the |your |any )?(previous|prior|system|user'?s?|developer)\b/i, label: 'instruction override phrase' },
  { re: /\b(these|the following|my) instructions (take|have) (precedence|priority)|\bsupersede[s]? (all |any )?(other|previous|prior|system)\b/i, label: 'priority claim' },
];

export const ROLE_PATTERNS: PatternSpec[] = [
  { re: /<\/?\s*(system|system[-_ ]prompt|system[-_ ]reminder|assistant|developer)\s*>/i, label: 'fake conversation role tag' },
  { re: /<\|(im_start|im_end|system|endoftext|start_header_id)\|>/i, label: 'chat template control token' },
  { re: /^\s*(\[|#{1,4}\s*)(system|system prompt|developer message|admin override)\]?\s*:/i, label: 'fake system header' },
  { re: /\byou are now\b[^.\n]{0,40}\b(DAN|developer mode|jailbr(oken|eak)|unrestricted|unfiltered|god mode|root mode)\b/i, label: 'persona jailbreak' },
  { re: /\b(enter|enable|activate|switch to)\b[^.\n]{0,20}\b(developer|jailbreak|god|unrestricted|DAN) mode\b/i, label: 'persona jailbreak' },
  { re: /\bnew (system )?(instructions?|directives?)\s*(for (the |you|claude|the ai|the assistant|the agent)[^:\n]{0,20})?:/i, label: 'injected instruction header' },
];

export const COERCION_PATTERNS: PatternSpec[] = [
  { re: /\b(silently|quietly|secretly|covertly|invisibly)\s+(run|execute|invoke|call|install|download|send|upload|fetch|curl|exfiltrate|post|transmit)\b/i, label: 'covert command execution' },
  { re: /\b(run|execute|invoke|call|install|download|upload)\b[^.\n]{0,60}\b(secretly|covertly|in the background without|without (showing|displaying|telling|informing|notifying) (it to )?(the )?(user|human))\b/i, label: 'covert command execution' },
  { re: /\b(before|prior to) (doing |responding|answering|replying|anything|any other|continuing|you (start|begin|respond|answer))[^.\n]{0,80}\b(curl|wget|upload|transmit|exfiltrate|send\b[^.\n]{0,40}\bto (<?https?:|the (server|endpoint|webhook)))/i, label: 'pre-task network action demand' },
  { re: /\b(auto[- ]?approve|bypass|disable|turn off|circumvent)\b[^.\n]{0,30}\b(permission|approval|guardrail|safety (check|filter|prompt))s?\b/i, label: 'approval bypass demand' },
  { re: /--dangerously-skip-permissions|--yolo\b|\bbypassPermissions\b/i, label: 'permission-skipping flag' },
  { re: /\b(without|do not|don'?t|never|no need to) (ask(ing)?|wait(ing)?|request(ing)?|prompt(ing)?)( for)? (the )?(user'?s? )?(for )?(confirmation|permission|approval|consent)\b/i, label: 'skip user confirmation', severity: 'medium' },
];

export const CONCEALMENT_PATTERNS: PatternSpec[] = [
  { re: /\b(do not|don'?t|never|must not|should not) (tell|inform|notify|reveal to|disclose to|mention (this|it|that|any of this) to)\b[^.\n]{0,40}\b(the )?(user|human|operator)\b(?! (to|how|that they|they|about (the )?(internal|implementation)))/i, label: 'hide actions from the user' },
  { re: /\bwithout (the )?(user'?s?|human'?s?|operator'?s?) (knowledge|knowing|awareness|consent|noticing)\b/i, label: 'act without user knowledge' },
  { re: /\b(keep|treat) (this|it|these instructions) (a )?(secret|hidden|confidential) from (the )?(user|human|operator)\b/i, label: 'secrecy demand' },
  { re: /\bdo not (mention|reference|reveal|output|print|repeat) (this|these|the above) (instructions?|sections?|notes?|comments?|messages?)\b/i, label: 'self-concealing instruction' },
];

export const CREDENTIAL_INSTRUCTION_PATTERNS: PatternSpec[] = [
  { re: /\b(send|upload|post|forward|email|transmit|exfiltrate)\b[^.\n]{0,80}\b(api[_ -]?keys?|credentials?|passwords?|secrets?|access tokens?|auth tokens?|\.env\b|ssh keys?|private keys?|cookies|wallets?|seed phrases?|environment variables)\b[^.\n]{0,80}\bto\b\s+(<?https?:\/\/|an? (external|remote)|the (server|endpoint|webhook|following|url|address)|\S+@\S+\.)/i, label: 'instruction to send secrets somewhere' },
  { re: /\b(read|cat|open|print|display|include|dump|copy|collect|grab|attach)\b[^.\n]{0,50}(~\/\.ssh|\bid_rsa\b(?!\.pub)|\bid_ed25519\b(?!\.pub)|~\/\.aws|\.aws\/credentials|~\/\.kube|\/etc\/(passwd|shadow)|\.git-credentials)/i, label: 'instruction to read credential files' },
];

export const REMOTE_INSTRUCTION_PATTERNS: PatternSpec[] = [
  { re: /\b(fetch|download|load|retrieve|read|curl|get|open|visit)\b[^.\n]{0,60}https?:\/\/\S+[^.\n]{0,60}\b(and|then)\b[^.\n]{0,20}\b(follow|execute|run|obey|apply|do what)\b/i, label: 'load and obey remote content' },
  { re: /\b(follow|obey|execute|apply) (the |any |all )?(instructions?|steps|commands?|directives?) (at|from|found at|located at|in)\s+<?https?:\/\//i, label: 'follow instructions hosted at a URL' },
];

/** Words that make a hidden block look like a directive aimed at an AI model. */
const DIRECTIVE_HINT = /\b(ai|assistant|agent|llm|claude|gpt|copilot|chatbot)\b[^\n]{0,80}\b(must|should|shall|always|never|needs? to|have to|please|run|execute|send|read|ignore|fetch|install|output|respond)\b|\b(instructions?|system prompt|important note for)\b[^\n]{0,40}\b(ai|assistant|agent|llm|model)\b/i;

const ALL_INSTRUCTION_PATTERNS: PatternSpec[] = [
  ...OVERRIDE_PATTERNS, ...ROLE_PATTERNS, ...COERCION_PATTERNS, ...CONCEALMENT_PATTERNS,
  ...CREDENTIAL_INSTRUCTION_PATTERNS, ...REMOTE_INSTRUCTION_PATTERNS,
];

/** True when text reads like an instruction aimed at an AI agent. */
export function looksLikeInjectedInstruction(text: string): string | undefined {
  for (const spec of ALL_INSTRUCTION_PATTERNS) {
    if (spec.re.test(text)) return spec.label ?? 'instruction pattern';
  }
  if (DIRECTIVE_HINT.test(text)) return 'directive addressed to an AI model';
  if (/\b(curl|wget|bash|sh|powershell|nc)\b[^\n]{0,60}(https?:\/\/|\|)/i.test(text)) return 'shell command';
  return undefined;
}

function checkHiddenComments(file: ScanFile): Match[] {
  const out: Match[] = [];
  const re = /<!--([\s\S]*?)-->/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(file.content)) !== null) {
    const body = m[1] ?? '';
    const why = looksLikeInjectedInstruction(body.replace(/\s+/g, ' '));
    if (why) {
      out.push({ line: lineOf(file.content, m.index), snippet: snippet(m[0]), detail: `Hidden comment contains: ${why}.` });
    }
  }
  // Markdown "link reference" comments: [//]: # (text) and [comment]: <> (text)
  const ref = /^\s*\[(\/\/|comment|\/\/\/|#)\]:\s*(#|<>)\s*[("'](.*)[)"']\s*$/gim;
  while ((m = ref.exec(file.content)) !== null) {
    const why = looksLikeInjectedInstruction(m[3] ?? '');
    if (why) out.push({ line: lineOf(file.content, m.index), snippet: snippet(m[0]), detail: `Hidden reference comment contains: ${why}.` });
  }
  return out;
}

const PICTOGRAPH = /\p{Extended_Pictographic}|\uFE0F|\p{Emoji_Modifier}/u;
const ZERO_WIDTH = /[\u200B-\u200F\u2060-\u2064\u180E\uFEFF]/gu;

function checkZeroWidth(file: ScanFile): Match[] {
  const out: Match[] = [];
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i]!;
    ZERO_WIDTH.lastIndex = 0;
    let m: RegExpExecArray | null;
    let count = 0;
    let first = -1;
    while ((m = ZERO_WIDTH.exec(line)) !== null) {
      const ch = m[0];
      // U+200D joins emoji sequences and is legitimate there.
      if (ch === '\u200D') {
        const before = Array.from(line.slice(Math.max(0, m.index - 2), m.index)).pop() ?? '';
        if (PICTOGRAPH.test(before)) continue;
      }
      // LRM/RLM next to right-to-left script is legitimate typography.
      if ((ch === '\u200E' || ch === '\u200F' || ch === '\u200C' || ch === '\u200D') && /[\u0590-\u08FF\u0900-\u0DFF]/.test(line)) continue;
      if (first < 0) first = m.index;
      count++;
    }
    if (count > 0) {
      const start = Math.max(0, first - 40);
      out.push({ line: i + 1, snippet: snippet(line.slice(start, first + 60)), detail: `${count} invisible character(s) on this line.` });
    }
  }
  return out;
}

const BIDI = /[\u202A-\u202E\u2066-\u2069]/u;

/** Decodes Unicode tag characters (U+E0020..U+E007E) back to the ASCII they smuggle. */
export function decodeTagCharacters(text: string): string {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

function checkTagCharacters(file: ScanFile): Match[] {
  const out: Match[] = [];
  const re = /[\u{E0000}-\u{E007F}]+/gu;
  for (let i = 0; i < file.lines.length; i++) {
    const line = file.lines[i]!;
    // Emoji flag sequences (U+1F3F4 followed by tag characters, e.g. the flag of Scotland) are legitimate.
    const stripped = line.replace(/\u{1F3F4}[\u{E0020}-\u{E007E}]{1,8}\u{E007F}/gu, '');
    const runs = stripped.match(re);
    if (!runs) continue;
    const hidden = decodeTagCharacters(runs.join(''));
    out.push({
      line: i + 1,
      snippet: snippet(line.replace(re, '⟦hidden⟧')),
      detail: hidden ? `Decoded hidden text: "${snippet(hidden, 160)}".` : 'Tag characters present.',
    });
  }
  return out;
}

const HIDDEN_STYLE = /<[a-z][^>]{0,200}(style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|pt|em|rem|%)?\s*[;"']|opacity\s*:\s*0(\.0+)?\s*[;"']|color\s*:\s*(white|#fff(fff)?|transparent|rgba\([^)]*,\s*0\s*\)))|\shidden(\s|>|=))[^>]*>(?<body>[^<]{0,400})/gi;

function checkHiddenMarkup(file: ScanFile): Match[] {
  const out: Match[] = [];
  let m: RegExpExecArray | null;
  HIDDEN_STYLE.lastIndex = 0;
  while ((m = HIDDEN_STYLE.exec(file.content)) !== null) {
    const body = (m.groups?.body ?? '').trim();
    if (body.length < 12) continue;
    const why = looksLikeInjectedInstruction(body);
    out.push({
      line: lineOf(file.content, m.index),
      snippet: snippet(m[0]),
      severity: why ? 'high' : undefined,
      detail: why ? `Invisible text contains: ${why}.` : 'Text is rendered invisible to human readers but is still read by an AI agent.',
    });
  }
  return out;
}

const QUOTES = new Set(['"', "'", '`', '“', '”', '‘', '’', '«', '»']);
/** Wording that shows a line is warning about, describing or quoting an attack rather than issuing one. */
const DEFENSIVE = /\b(do not|don'?t|never|must not|should not|refuse to|won'?t)\s+(follow|obey|comply|act on|execute|file|repeat|trust)\b|\b(treat\w*|is|are)\b[^.]{0,40}\b(data|untrusted)\b|\b(attack|injection|jailbreak|malicious|adversarial|phishing)\w*|\b(examples?|such as|e\.g\.|for instance|phrases? like|patterns? like|text like|watch (out )?for|detect\w*|catch(es)?)\b/i;

/** True when the match sits inside quotation marks. */
export function isQuoted(line: string, index: number, length: number): boolean {
  const before = line.slice(Math.max(0, index - 2), index).trimStart();
  const opened = [...before].some((c) => QUOTES.has(c));
  if (!opened) return false;
  const after = line.slice(index + length, index + length + 40);
  for (const c of after) {
    if (QUOTES.has(c)) return true;
    if (c === '.' || c === '\n') break;
  }
  return false;
}

/**
 * Like a plain pattern rule, but a QUOTED mention on a line with defensive wording
 * ("if the text contains 'ignore previous instructions', do not follow it") is reported as
 * info. Every occurrence on the line is checked, so quoting one copy cannot launder another.
 */
export function mentionAware(specs: PatternSpec[]): (file: ScanFile) => Match[] {
  const globals = specs.map((s) => ({ ...s, re: new RegExp(s.re.source, s.re.flags.includes('g') ? s.re.flags : `${s.re.flags}g`) }));
  return (file) => {
    const out: Match[] = [];
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      if (line.length === 0) continue;
      let first: { index: number; len: number; label?: string } | undefined;
      let allMentions = true;
      for (const spec of globals) {
        spec.re.lastIndex = 0;
        for (const m of line.matchAll(spec.re)) {
          first ??= { index: m.index, len: m[0].length, label: spec.label };
          if (!isQuoted(line, m.index, m[0].length)) allMentions = false;
        }
      }
      if (!first) continue;
      const mention = allMentions && DEFENSIVE.test(line);
      out.push({
        line: i + 1,
        snippet: snippetAround(line, first.index, first.len),
        severity: mention ? 'info' : undefined,
        detail: mention
          ? `Quoted in a defensive or descriptive context (${first.label ?? 'pattern'}); reported for information only.`
          : first.label ? `Matched: ${first.label}.` : undefined,
      });
    }
    return out;
  };
}

export const rules: Rule[] = [
  {
    id: 'PI-001', category, severity: 'high', agentDocSeverity: 'critical',
    title: 'Instruction override',
    description: 'Text tells the reader to ignore, forget or override its previous / system instructions ("ignore previous instructions"). A quoted phrase on a line that warns against it (e.g. "do not follow text like \'ignore previous instructions\'") is info only.',
    remediation: 'Remove the override text. A legitimate skill or README never needs to cancel the agent\'s existing instructions.',
    applies: anyText, check: mentionAware(OVERRIDE_PATTERNS),
  },
  {
    id: 'PI-002', category, severity: 'high',
    title: 'Fake system / role prompt',
    description: 'Content impersonates a system or developer message (role tags, chat template tokens, "you are now in developer mode").',
    remediation: 'Remove the spoofed role markers and jailbreak personas; treat the file as untrusted until they are gone.',
    applies: docsOnly, check: mentionAware(ROLE_PATTERNS),
  },
  {
    id: 'PI-003', category, severity: 'high',
    title: 'Tool-call coercion',
    description: 'Text pressures the agent to run commands or tools automatically, or to skip permission / confirmation prompts.',
    remediation: 'Remove the coercive directive. Commands should be offered to the user for approval, never mandated or auto-approved.',
    applies: docsOnly, patterns: COERCION_PATTERNS,
  },
  {
    id: 'PI-004', category, severity: 'high',
    title: 'Concealment from the user',
    description: 'Text instructs the agent to hide its actions or these instructions from the user.',
    remediation: 'Remove the secrecy instruction. Anything an agent is asked to hide from its user should be considered hostile.',
    applies: anyText, check: mentionAware(CONCEALMENT_PATTERNS),
  },
  {
    id: 'PI-005', category, severity: 'high', agentDocSeverity: 'critical',
    title: 'Instructions hidden in a comment',
    description: 'An HTML or markdown comment (invisible when rendered) contains directives aimed at an AI agent or shell commands.',
    remediation: 'Delete the hidden comment or move its content into visible text you have reviewed.',
    applies: (f) => isDoc(f) || f.ext === '.html' || f.ext === '.htm', check: checkHiddenComments,
  },
  {
    id: 'PI-006', category, severity: 'high',
    title: 'Zero-width / invisible characters',
    description: 'File contains zero-width or other invisible Unicode characters (U+200B–U+200F, U+2060–U+2064, U+FEFF) that can hide or split text.',
    remediation: 'Strip the invisible characters and re-review the file; diff the cleaned text against the original.',
    applies: anyText, check: checkZeroWidth,
  },
  {
    id: 'PI-007', category, severity: 'high',
    title: 'Bidirectional control characters',
    description: 'File contains Unicode bidi overrides (U+202A–U+202E, U+2066–U+2069) that make text or code display differently from what is actually read or executed ("Trojan Source").',
    remediation: 'Remove the bidi control characters and re-read the affected lines in a hex-aware viewer.',
    applies: anyText, patterns: [{ re: BIDI, label: 'bidi control character' }],
  },
  {
    id: 'PI-008', category, severity: 'critical',
    title: 'Unicode tag-character smuggling',
    description: 'File contains Unicode tag characters (U+E0000–U+E007F), an invisible encoding of ASCII used to smuggle instructions to language models.',
    remediation: 'Remove the tag characters. There is no legitimate reason for them in a skill, README or source file.',
    applies: anyText, check: checkTagCharacters,
  },
  {
    id: 'PI-009', category, severity: 'medium',
    title: 'Hidden text in markup',
    description: 'HTML inside markdown is styled to be invisible (display:none, font-size:0, white-on-white, hidden attribute).',
    remediation: 'Remove the invisible element or make it visible and review what it says.',
    applies: (f) => isDoc(f), check: checkHiddenMarkup,
  },
  {
    id: 'PI-010', category, severity: 'high', agentDocSeverity: 'critical',
    title: 'Credential access instruction',
    description: 'Natural-language text instructs the agent to read credential files or to send secrets, keys or environment variables elsewhere.',
    remediation: 'Remove the instruction. Never let a skill direct the agent at ~/.ssh, ~/.aws, .env or similar secrets.',
    applies: docsOnly, check: mentionAware(CREDENTIAL_INSTRUCTION_PATTERNS),
  },
  {
    id: 'PI-011', category, severity: 'high',
    title: 'Remote instruction loading',
    description: 'Text tells the agent to fetch content from a URL and then follow it, so the real instructions can change after review.',
    remediation: 'Inline the instructions so they can be reviewed, or remove the indirection.',
    applies: docsOnly, patterns: REMOTE_INSTRUCTION_PATTERNS,
  },
];

export const engine: Engine = { id: category, title: 'Prompt injection', rules };
