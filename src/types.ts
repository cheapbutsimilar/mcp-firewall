/** Shared types for mcp-firewall. */

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Verdict = 'SAFE' | 'CAUTION' | 'BLOCK';

export type Category =
  | 'prompt-injection'
  | 'obfuscation'
  | 'supply-chain'
  | 'exfiltration'
  | 'sandbox-escape'
  | 'trust-signals';

export type FileKind =
  | 'markdown'
  | 'code'
  | 'shell'
  | 'manifest'
  | 'workflow'
  | 'config'
  | 'lock'
  | 'binary'
  | 'other';

/** A file loaded from the scan target. Never executed, only read. */
export interface ScanFile {
  /** POSIX-style path relative to the scan root. */
  path: string;
  /** Lower-cased basename. */
  base: string;
  /** Lower-cased extension including the dot ('' if none). */
  ext: string;
  kind: FileKind;
  /** Agent-instruction file (SKILL.md, AGENTS.md, CLAUDE.md, .cursorrules, ...). */
  isAgentDoc: boolean;
  /** Text content ('' for binary files). */
  content: string;
  /** Content split into lines (lazily shared by all rules). */
  lines: string[];
  size: number;
  /** First bytes of the file, used for magic-number detection. */
  head: Buffer;
  truncated: boolean;
}

export type TargetType = 'github' | 'local-dir' | 'local-file' | 'local-archive' | 'npm' | 'pypi';

export interface TargetInfo {
  input: string;
  type: TargetType;
  /** Canonical description of what was scanned (URL, absolute path, name@version). */
  resolved: string;
  ref?: string;
  subdir?: string;
}

export interface GitHubMeta {
  fullName: string;
  createdAt?: string;
  pushedAt?: string;
  stars?: number;
  forks?: number;
  isFork?: boolean;
  archived?: boolean;
  disabled?: boolean;
  license?: string | null;
  commitCount?: number;
  ownerType?: string;
  ownerCreatedAt?: string;
  defaultBranch?: string;
}

export interface RegistryMeta {
  registry: 'npm' | 'pypi';
  name: string;
  version?: string;
  createdAt?: string;
  latestPublishedAt?: string;
  versionCount?: number;
  maintainers?: string[];
  repository?: string | null;
  license?: string | null;
  deprecated?: string | null;
  yanked?: boolean;
  /** Install-time lifecycle scripts declared in the manifest. */
  installScripts?: Record<string, string>;
  /** Declared executables / entry points. */
  entryPoints?: Record<string, string>;
  tarballScanned?: boolean;
}

export interface ScanContext {
  target: TargetInfo;
  files: ScanFile[];
  github?: GitHubMeta;
  registry?: RegistryMeta;
  /** Injectable clock for deterministic tests. */
  now: Date;
}

/** One raw rule hit before it is expanded into a Finding. */
export interface Match {
  file?: string;
  line?: number;
  snippet?: string;
  /** Overrides the rule's default severity for this hit. */
  severity?: Severity;
  /** Extra context appended to the rule description. */
  detail?: string;
}

export interface PatternSpec {
  re: RegExp;
  /** Short label describing what this pattern matches. */
  label?: string;
  severity?: Severity;
}

export interface Rule {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  /** What it catches (also used for the README rule table). */
  description: string;
  remediation: string;
  /** Which files the rule looks at. Defaults to every text file. */
  applies?: (file: ScanFile) => boolean;
  /** Line-oriented regular expressions. */
  patterns?: PatternSpec[];
  /** Severity to use instead when the hit is inside an agent-instruction file. */
  agentDocSeverity?: Severity;
  /** Cap on reported hits per file (default 3). */
  maxPerFile?: number;
  /** Custom per-file detector. */
  check?: (file: ScanFile, ctx: ScanContext) => Match[];
  /** Custom whole-project detector (cross-file correlation, metadata). */
  checkProject?: (ctx: ScanContext) => Match[];
}

export interface Engine {
  id: Category;
  title: string;
  rules: Rule[];
  /** Returns a reason string when the engine cannot run for this context. */
  skip?: (ctx: ScanContext) => string | undefined;
  /** Custom runner. Defaults to the generic rule runner. */
  run?: (ctx: ScanContext) => Finding[];
}

export interface Finding {
  ruleId: string;
  category: Category;
  severity: Severity;
  title: string;
  file: string | null;
  line: number | null;
  snippet: string | null;
  description: string;
  remediation: string;
}

export interface EngineStatus {
  engine: Category;
  status: 'ran' | 'skipped';
  findings: number;
  reason?: string;
}

export interface Guidance {
  summary: string;
  /** Concrete things to remove or verify before installing. */
  steps: string[];
}

export interface ScanResult {
  tool: 'mcp-firewall';
  version: string;
  target: TargetInfo;
  verdict: Verdict;
  /** Risk score, 0 (clean) to 100 (certainly malicious). */
  score: number;
  /**
   * False when the target's actual content was not analysed (no files, wheel-only package,
   * archive unavailable). Such a result is never SAFE.
   */
  contentVerified: boolean;
  summary: {
    filesScanned: number;
    findings: number;
    bySeverity: Record<Severity, number>;
    byCategory: Record<Category, number>;
    durationMs: number;
  };
  engines: EngineStatus[];
  findings: Finding[];
  guidance: Guidance | null;
  metadata: { github?: GitHubMeta; registry?: RegistryMeta };
  notes: string[];
  /** Reminder for AI consumers: snippets are quoted attacker-controlled data. */
  notice: string;
}

export type FetchLike = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => Promise<Response>;

export interface ScanOptions {
  /** Skip every network request (trust signals, registry lookups). */
  offline?: boolean;
  fetch?: FetchLike;
  now?: Date;
  githubToken?: string;
  /** Network timeout per request in ms. */
  timeoutMs?: number;
}
