/**
 * Engine 3: supply chain.
 * Anything that runs automatically at install / build time, plus dependency
 * tricks (typosquats, non-registry sources).
 */
import path from 'node:path';
import { isText } from '../files.js';
import type { Engine, Match, PatternSpec, Rule, ScanContext, ScanFile, Severity } from '../types.js';
import { editDistance } from '../util/distance.js';
import { lineOf, snippet } from '../util/text.js';
import { KNOWN_LEGIT_NPM, KNOWN_LEGIT_PYPI, POPULAR_NPM, POPULAR_NPM_SCOPES, POPULAR_PYPI } from './popular-packages.js';
import { EGRESS_DESTINATIONS, NETWORK_CALLS, PIPE_TO_SHELL, REVERSE_SHELL, SENSITIVE_SOURCES, firstMatch } from './signatures.js';

const category = 'supply-chain' as const;

/** npm lifecycle scripts that run without the user asking, on `npm install`. */
export const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall', 'prepare'] as const;

/** Commands that are routine in install hooks. Each `&&`-separated part must match one of these. */
export const BENIGN_HOOK_COMMANDS: RegExp[] = [
  /^$/,
  /^(npx |pnpm exec |yarn )?tsc( (-p|--project|-b|--build) [\w./-]+)?$/,
  /^(npx |pnpm exec |yarn )?(tsup|tshy|unbuild|tsdown|rollup -c|vite build|ngcc|pkgroll)( --[\w-]+)*$/,
  /^(is-ci \|\| )?(npx )?husky( install)?( [\w./-]+)?( \|\| true)?$/,
  /^(npx )?(lefthook install|simple-git-hooks|patch-package|prisma generate)$/,
  /^(node-gyp rebuild|node-gyp-build|prebuild-install( [\w -=./|]+)?|node-pre-gyp install( --[\w-]+(=[\w-]+)?)*)$/,
  /^(opencollective-postinstall|opencollective)( \|\| (true|exit 0))?$/,
  /^echo ["']?[\w .,:!-]*["']?$/,
  /^exit 0$|^true$/,
  /^(shx )?chmod \+x [\w./*-]+$/,
];

export const DANGEROUS_HOOK_PATTERNS: PatternSpec[] = [
  ...PIPE_TO_SHELL,
  ...REVERSE_SHELL,
  ...EGRESS_DESTINATIONS,
  { re: /\b(curl|wget|nc|ncat|certutil|bitsadmin|scp)\b/, label: 'network download tool' },
  { re: /\b(powershell|pwsh)\b/i, label: 'PowerShell' },
  { re: /\b(node|python\d?|ruby|perl|php|deno|bun)\s+(-e|-c|-p|--eval|--print|eval)\b/, label: 'inline interpreter code' },
  { re: /\bbase64\b|\beval\b|\batob\b|\bxxd\b/, label: 'decode / eval' },
  { re: /https?:\/\//, label: 'remote URL' },
  { re: /\b(ba|z)?sh\s+-c\b|\bcmd(\.exe)?\s+\/c\b/, label: 'nested shell' },
  { re: /\$(\{)?(NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY)\b|\.ssh\/|\.npmrc/, label: 'credential access' },
  { re: /\brm\s+-[a-z]*r[a-z]*\s+(\/|~|\$HOME)(\s|$)|>\s*~\/\.(bash|zsh)rc/, label: 'filesystem tampering' },
];

interface PackageJson {
  name?: unknown;
  scripts?: Record<string, unknown>;
  dependencies?: Record<string, unknown>;
  devDependencies?: Record<string, unknown>;
  optionalDependencies?: Record<string, unknown>;
  peerDependencies?: Record<string, unknown>;
}

const pkgCache = new WeakMap<ScanFile, PackageJson | null>();
function parsePackageJson(file: ScanFile): PackageJson | null {
  if (file.base !== 'package.json') return null;
  let parsed = pkgCache.get(file);
  if (parsed === undefined) {
    try {
      const value: unknown = JSON.parse(file.content);
      parsed = value && typeof value === 'object' && !Array.isArray(value) ? (value as PackageJson) : null;
    } catch {
      parsed = null;
    }
    pkgCache.set(file, parsed);
  }
  return parsed;
}

function lineOfKey(file: ScanFile, key: string): number | undefined {
  const needle = `"${key}"`;
  const idx = file.lines.findIndex((l) => l.includes(needle));
  return idx >= 0 ? idx + 1 : undefined;
}

function scriptsOf(pkg: PackageJson): Record<string, string> {
  const out: Record<string, string> = {};
  if (pkg.scripts && typeof pkg.scripts === 'object') {
    for (const [k, v] of Object.entries(pkg.scripts)) if (typeof v === 'string') out[k] = v;
  }
  return out;
}

/** Shared budget for expanding one lifecycle hook. Untrusted manifests must not control our work. */
export const EXPANSION_LIMITS = { maxCommands: 256, maxBytes: 64 * 1024, maxDepth: 16 };

export interface Expansion {
  /** Fully expanded command parts, in execution order. */
  parts: string[];
  /** A script referenced itself, directly or through other scripts. */
  cyclic: boolean;
  /** The command / byte / depth budget was exhausted; `parts` is incomplete. */
  truncated: boolean;
}

/**
 * Expands `npm run x` / `yarn x` references so a hook cannot hide behind an alias.
 * Each script name is expanded at most once (which also breaks cycles and repeated
 * references) and the total number of commands and bytes is capped.
 */
export function expandScriptDetailed(command: string, scripts: Record<string, string>, self?: string): Expansion {
  const result: Expansion = { parts: [], cyclic: false, truncated: false };
  const expanded = new Set<string>();
  const stack = new Set<string>(self !== undefined ? [self] : []);
  let bytes = 0;

  const push = (part: string): boolean => {
    if (result.parts.length >= EXPANSION_LIMITS.maxCommands || bytes + part.length > EXPANSION_LIMITS.maxBytes) {
      result.truncated = true;
      return false;
    }
    bytes += part.length;
    result.parts.push(part);
    return true;
  };

  const walk = (cmd: string, depth: number): void => {
    // Cap the text we split, so a multi-megabyte script line cannot dominate the scan.
    const text = cmd.length > EXPANSION_LIMITS.maxBytes ? cmd.slice(0, EXPANSION_LIMITS.maxBytes) : cmd;
    if (text.length < cmd.length) result.truncated = true;
    for (const raw of text.split(/&&|\|\||;/)) {
      if (result.truncated) return;
      const part = raw.trim();
      const m = /^(?:npm|pnpm|yarn|bun)(?: run(?:-script)?)? ([\w:.-]+)(?: --.*)?$/.exec(part);
      const name = m?.[1];
      const target = name !== undefined && Object.hasOwn(scripts, name) ? scripts[name] : undefined;
      if (name === undefined || target === undefined) {
        if (!push(part)) return;
        continue;
      }
      if (stack.has(name)) {
        result.cyclic = true;
        if (!push(part)) return;
        continue;
      }
      if (expanded.has(name)) {
        // Already expanded once: its content is in `parts`; keep the reference itself.
        if (!push(part)) return;
        continue;
      }
      if (depth >= EXPANSION_LIMITS.maxDepth) {
        result.truncated = true;
        return;
      }
      expanded.add(name);
      stack.add(name);
      walk(target, depth + 1);
      stack.delete(name);
    }
  };

  walk(command, 0);
  return result;
}

/** Convenience wrapper returning only the expanded parts. */
export function expandScript(command: string, scripts: Record<string, string>, self?: string): string[] {
  return expandScriptDetailed(command, scripts, self).parts;
}

export function classifyHook(command: string, scripts: Record<string, string>, self?: string): { level: 'benign' | 'unknown' | 'dangerous'; why?: string } {
  const { parts, cyclic, truncated } = expandScriptDetailed(command, scripts, self);
  const danger = firstMatch(DANGEROUS_HOOK_PATTERNS, parts.join(' && '));
  if (danger) return { level: 'dangerous', why: danger.label };
  // An incomplete or self-referencing expansion can never be vouched for as routine.
  if (!cyclic && !truncated && parts.every((p) => BENIGN_HOOK_COMMANDS.some((re) => re.test(p)))) return { level: 'benign' };
  return { level: 'unknown' };
}

function eachHook(file: ScanFile): Array<{ hook: string; command: string; scripts: Record<string, string>; line?: number }> {
  const pkg = parsePackageJson(file);
  if (!pkg) return [];
  const scripts = scriptsOf(pkg);
  return INSTALL_HOOKS.filter((h) => scripts[h] !== undefined).map((hook) => ({
    hook, command: scripts[hook]!, scripts, line: lineOfKey(file, hook),
  }));
}

function checkLifecycleHooks(file: ScanFile): Match[] {
  return eachHook(file).flatMap(({ hook, command, scripts, line }): Match[] => {
    const cls = classifyHook(command, scripts, hook);
    if (cls.level === 'dangerous') return []; // SC-002 reports it
    return [{
      line,
      snippet: snippet(`"${hook}": "${command}"`),
      // "prepare" does not run when a published tarball is installed, only for git / local installs.
      severity: cls.level === 'benign' ? 'info' : hook === 'prepare' ? 'low' : 'medium',
      detail: cls.level === 'benign'
        ? `"${hook}" only runs a routine build command.`
        : hook === 'prepare'
          ? '"prepare" runs automatically when the package is installed from git or a local directory.'
          : `"${hook}" runs automatically during npm install.`,
    }];
  });
}

function checkDangerousHooks(file: ScanFile): Match[] {
  return eachHook(file).flatMap(({ hook, command, scripts, line }): Match[] => {
    const cls = classifyHook(command, scripts, hook);
    if (cls.level !== 'dangerous') return [];
    const expanded = expandScript(command, scripts, hook).join(' && ');
    return [{
      line,
      snippet: snippet(`"${hook}": "${expanded}"`),
      detail: `"${hook}" contains ${cls.why}.`,
    }];
  });
}

function checkExpansionLimit(file: ScanFile): Match[] {
  return eachHook(file).flatMap(({ hook, command, scripts, line }): Match[] => {
    const { parts, cyclic, truncated } = expandScriptDetailed(command, scripts, hook);
    if (!cyclic && !truncated) return [];
    const why = [
      cyclic && 'a script refers back to itself',
      truncated && `expansion stopped at the limit (${EXPANSION_LIMITS.maxCommands} commands / ${EXPANSION_LIMITS.maxBytes >> 10} KB / depth ${EXPANSION_LIMITS.maxDepth}) after ${parts.length} command(s)`,
    ].filter(Boolean).join('; ');
    return [{ line, snippet: snippet(`"${hook}": "${command}"`), detail: `"${hook}": ${why}.` }];
  });
}

const SCRIPT_REF = /(?:^|[\s;&|])(?:(?:node|python\d?|bash|sh|zsh|ts-node|tsx|bun|deno run|ruby|perl)\s+(?:-[\w-]+(?:=\S+)?\s+)*)?((?:\.{1,2}\/)?[\w@./-]+\.(?:c?js|mjs|ts|py|sh|bash|rb|pl))\b/g;

const EXEC_IN_SCRIPT = /\bchild_process\b|\b(exec|execSync|execFile|spawn|spawnSync)\s*\(|\bsubprocess\b|\bos\.(system|popen)\b|(?<![.\w])eval\s*\(|\bnew Function\b|\bchmod\b/;

function checkHookScripts(ctx: ScanContext): Match[] {
  const out: Match[] = [];
  const byPath = new Map(ctx.files.map((f) => [f.path, f]));
  for (const file of ctx.files) {
    for (const { hook, command, scripts, line } of eachHook(file)) {
      const expanded = expandScript(command, scripts, hook).join(' && ');
      const dir = path.posix.dirname(file.path);
      SCRIPT_REF.lastIndex = 0;
      let m: RegExpExecArray | null;
      const seen = new Set<string>();
      while ((m = SCRIPT_REF.exec(expanded)) !== null) {
        const rel = path.posix.normalize(path.posix.join(dir === '.' ? '' : dir, m[1]!));
        const script = byPath.get(rel);
        if (!script || seen.has(rel) || !isText(script)) continue;
        seen.add(rel);
        const network = firstMatch(NETWORK_CALLS, script.content);
        const dest = firstMatch(EGRESS_DESTINATIONS, script.content);
        const creds = firstMatch(SENSITIVE_SOURCES, script.content);
        const pipe = firstMatch(PIPE_TO_SHELL, script.content) ?? firstMatch(REVERSE_SHELL, script.content);
        const exec = EXEC_IN_SCRIPT.test(script.content);
        if (!network && !dest && !creds && !pipe && !exec) continue;
        const traits = [
          network && `network access (${network.label})`,
          dest && `suspicious destination (${dest.label})`,
          creds && `credential access (${creds.label})`,
          pipe && `download-and-execute (${pipe.label})`,
          exec && 'process execution',
        ].filter(Boolean).join(', ');
        const severity: Severity = dest || creds || pipe ? 'critical' : 'high';
        out.push({
          file: file.path, line, severity,
          snippet: snippet(`"${hook}": "${command}" → ${rel}`),
          detail: `Install hook "${hook}" runs ${rel}, which performs: ${traits}.`,
        });
      }
    }
  }
  return out;
}

// ---------- Python ----------

export const SETUP_PY_CMDCLASS: PatternSpec[] = [
  { re: /class\s+\w+\s*\(\s*(?:\w+\.)*(install|develop|egg_info|build_py|sdist|bdist_egg|install_lib|install_scripts)\s*\)/, label: 'custom setuptools command class' },
  { re: /cmdclass\s*=\s*\{[^}\n]*['"](install|develop|egg_info|build_py|sdist)['"]/, label: 'cmdclass override' },
];

export const SETUP_PY_RISKY: PatternSpec[] = [
  { re: /\burllib\.request\b|\burlopen\s*\(|\brequests\.(get|post)\s*\(|\bhttp\.client\b|\bsocket\.(socket|create_connection)\s*\(|\burlretrieve\s*\(/, label: 'network access', severity: 'high' },
  { re: /(?<![.\w])(exec|eval)\s*\(\s*(?!open\([^)]*\)\.read\(\)|compile\(open\()/, label: 'exec / eval', severity: 'high' },
  { re: /\bbase64\.(b64decode|b32decode|b16decode)\s*\(|\bmarshal\.loads\s*\(|\b__import__\s*\(/, label: 'decoding / dynamic import', severity: 'high' },
  { re: /\bos\.(system|popen)\s*\(|\bsubprocess\.(run|call|Popen|check_output|check_call|getoutput)\s*\(/, label: 'process execution', severity: 'medium' },
];

const KNOWN_BUILD_BACKENDS = /^(setuptools\.build_meta(:__legacy__)?|hatchling\.build|flit_core\.buildapi|flit\.buildapi|poetry\.core\.masonry\.api|poetry_dynamic_versioning\.backend|pdm\.backend|pdm\.pep517\.api|maturin|scikit_build_core\.build|mesonpy|uv_build|whey|sipbuild\.api|setuptools_scm\.build_meta|jupyter_packaging\.build_api|hatch_jupyter_builder\.build)$/;

function checkPyprojectBackend(file: ScanFile): Match[] {
  if (file.base !== 'pyproject.toml') return [];
  const out: Match[] = [];
  const section = /^\[build-system\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(file.content);
  if (!section) return out;
  const offset = section.index;
  const body = section[1] ?? '';
  const backendPath = /^\s*backend-path\s*=\s*(.+)$/m.exec(body);
  if (backendPath) {
    out.push({
      line: lineOf(file.content, offset + section[0].indexOf(backendPath[0])),
      snippet: snippet(backendPath[0]),
      detail: 'An in-tree build backend (backend-path) runs arbitrary project code during pip install / build.',
    });
  }
  const backend = /^\s*build-backend\s*=\s*["']([^"']+)["']/m.exec(body);
  if (backend && !KNOWN_BUILD_BACKENDS.test(backend[1]!) && !backendPath) {
    out.push({
      line: lineOf(file.content, offset + section[0].indexOf(backend[0])),
      snippet: snippet(backend[0]),
      severity: 'low',
      detail: `Build backend "${backend[1]}" is not one of the well-known backends.`,
    });
  }
  return out;
}

// ---------- CI / build files ----------

export const WORKFLOW_PATTERNS: PatternSpec[] = [
  { re: /\$\{\{\s*secrets\.[\w-]+\s*\}\}[^\n]*\b(curl|wget|nc)\b|\b(curl|wget|nc)\b[^\n]*\$\{\{\s*secrets\.[\w-]+\s*\}\}/, label: 'secret passed to a network command', severity: 'high' },
  { re: /^(?!\s*[\w-]+:\s*\$\{\{)[^#\n]*\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion|head_commit)\.(title|body|message|head\.ref|head\.label)/, label: 'untrusted event text interpolated into a step (script injection)', severity: 'medium' },
  { re: /\bACTIONS_RUNTIME_TOKEN\b|\bACTIONS_ID_TOKEN_REQUEST_TOKEN\b[^\n]*\b(curl|echo|base64)\b/, label: 'runner token handling', severity: 'medium' },
];

function checkWorkflow(file: ScanFile): Match[] {
  const out: Match[] = [];
  if (/\bpull_request_target\b/.test(file.content)) {
    const m = /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|refs\/pull\/\$\{\{/.exec(file.content);
    if (m) {
      out.push({
        line: lineOf(file.content, m.index), snippet: snippet(m[0]),
        detail: 'pull_request_target checks out untrusted PR code while holding repository secrets.',
      });
    }
  }
  return out;
}

export const BUILD_SCRIPT_PATTERNS: PatternSpec[] = [
  { re: /Command::new\(\s*"(curl|wget|sh|bash|zsh|powershell|pwsh|cmd|python\d?|node|nc)"/, label: 'build.rs spawns a shell / downloader' },
  { re: /\b(reqwest|ureq|hyper|attohttpc|minreq)::|\bTcpStream::connect\b|\bstd::net::/, label: 'build.rs opens a network connection' },
  { re: /\$\(shell\s+[^)\n]*\b(curl|wget|nc)\b/, label: 'Makefile $(shell …) downloads at parse time' },
  { re: /\bexecute_process\s*\([^)\n]*\b(curl|wget|bash|sh|powershell)\b|\bfile\s*\(\s*DOWNLOAD\b/, label: 'CMake downloads / executes at configure time' },
];

// ---------- dependencies ----------

interface Dep {
  ecosystem: 'npm' | 'pypi';
  name: string;
  spec: string;
  line?: number;
}

function npmDeps(file: ScanFile): Dep[] {
  const pkg = parsePackageJson(file);
  if (!pkg) return [];
  const out: Dep[] = [];
  if (typeof pkg.name === 'string') out.push({ ecosystem: 'npm', name: pkg.name, spec: '', line: lineOfKey(file, 'name') });
  for (const group of [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies]) {
    if (!group || typeof group !== 'object') continue;
    for (const [name, spec] of Object.entries(group)) {
      out.push({ ecosystem: 'npm', name, spec: typeof spec === 'string' ? spec : '', line: lineOfKey(file, name) });
    }
  }
  return out;
}

const PY_REQ = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*((?:[=<>!~]=?|@)\s*[^;#]*)?/;

function pypiDeps(file: ScanFile): Dep[] {
  const out: Dep[] = [];
  if (/^requirements[\w.-]*\.txt$/.test(file.base)) {
    file.lines.forEach((line, i) => {
      if (/^\s*(#|-|$)/.test(line) || /^\s*(https?|git\+)/.test(line)) return;
      const m = PY_REQ.exec(line);
      if (m) out.push({ ecosystem: 'pypi', name: m[1]!, spec: (m[3] ?? '').trim(), line: i + 1 });
    });
  } else if (file.base === 'pyproject.toml') {
    let m: RegExpExecArray | null;
    const addStrings = (block: string, blockOffset: number): void => {
      const strings = /["']([^"'\n]+)["']/g;
      let sm: RegExpExecArray | null;
      while ((sm = strings.exec(block)) !== null) {
        const req = PY_REQ.exec(sm[1]!);
        if (req && !/^(git\+|https?:)/.test(sm[1]!)) {
          out.push({ ecosystem: 'pypi', name: req[1]!, spec: (req[3] ?? '').trim(), line: lineOf(file.content, blockOffset + sm.index) });
        }
      }
    };
    // PEP 621 / PEP 518 arrays: dependencies = [...], requires = [...]
    const arrays = /^\s*(?:dependencies|requires)\s*=\s*\[([\s\S]*?)\]/gm;
    while ((m = arrays.exec(file.content)) !== null) addStrings(m[1]!, m.index + m[0].indexOf(m[1]!));
    // Every array inside the optional-dependencies / dependency-groups tables.
    const tables = /^\[(?:project\.optional-dependencies|dependency-groups)\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/gm;
    while ((m = tables.exec(file.content)) !== null) addStrings(m[1]!, m.index + m[0].indexOf(m[1]!));
    const poetry = /^\[tool\.poetry(?:\.group\.[\w-]+)?\.dependencies\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/gm;
    while ((m = poetry.exec(file.content)) !== null) {
      const start = lineOf(file.content, m.index);
      (m[1] ?? '').split('\n').forEach((line, i) => {
        const kv = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/.exec(line);
        if (kv && kv[1] !== 'python') out.push({ ecosystem: 'pypi', name: kv[1]!, spec: kv[2]!, line: start + i });
      });
    }
  }
  return out;
}

const normalizePy = (name: string): string => name.toLowerCase().replace(/[._]+/g, '-');

const PYPI_NORMALIZED = POPULAR_PYPI.map(normalizePy);

/** Returns the popular package a name imitates, if any. */
export function typosquatOf(name: string, ecosystem: 'npm' | 'pypi'): { target: string; distance: number } | undefined {
  if (ecosystem === 'npm' && name.startsWith('@')) {
    const scope = name.split('/')[0]!.toLowerCase();
    if (POPULAR_NPM_SCOPES.includes(scope)) return undefined;
    for (const popular of POPULAR_NPM_SCOPES) {
      const d = editDistance(scope, popular, 2);
      if (d >= 1 && d <= (popular.length >= 12 ? 2 : 1)) return { target: `${popular}/…`, distance: d };
    }
    return undefined;
  }
  const candidate = ecosystem === 'pypi' ? normalizePy(name) : name.toLowerCase();
  const popularList = ecosystem === 'npm' ? POPULAR_NPM : PYPI_NORMALIZED;
  const legit = ecosystem === 'npm' ? KNOWN_LEGIT_NPM : KNOWN_LEGIT_PYPI;
  if (candidate.length < 4 || popularList.includes(candidate) || legit.includes(candidate)) return undefined;
  // "<name>2" / "<name>3" successors (mysql2, httpx2, boto3) are an established legitimate naming pattern.
  if (/\d$/.test(candidate) && popularList.includes(candidate.replace(/\d$/, ''))) return undefined;
  for (const popular of popularList) {
    if (popular.length < 5) continue;
    const limit = popular.length >= 10 ? 2 : 1;
    const d = editDistance(candidate, popular, limit);
    if (d >= 1 && d <= limit) return { target: popular, distance: d };
    // Separator games: "crossenv" / "cross_env" / "cross.env" for "cross-env".
    if (candidate.replace(/[-_.]/g, '') === popular.replace(/[-_.]/g, '')) return { target: popular, distance: 1 };
  }
  return undefined;
}

function checkTyposquat(file: ScanFile): Match[] {
  const deps = file.base === 'package.json' ? npmDeps(file) : pypiDeps(file);
  const out: Match[] = [];
  for (const dep of deps) {
    const hit = typosquatOf(dep.name, dep.ecosystem);
    if (hit) {
      out.push({
        line: dep.line,
        snippet: snippet(dep.ecosystem === 'pypi' ? `${dep.name}${dep.spec}` : dep.spec ? `${dep.name}@${dep.spec}` : dep.name),
        detail: `"${dep.name}" is ${hit.distance} edit(s) away from the popular ${dep.ecosystem} package "${hit.target}".`,
      });
    }
  }
  return out;
}

function checkRegistryTyposquat(ctx: ScanContext): Match[] {
  if (!ctx.registry) return [];
  const hit = typosquatOf(ctx.registry.name, ctx.registry.registry);
  if (!hit) return [];
  // Avoid a duplicate when the downloaded tarball's own manifest already reported the same name.
  if (ctx.files.some((f) => f.base === 'package.json' && npmDeps(f)[0]?.name === ctx.registry!.name)) return [];
  return [{
    snippet: ctx.registry.name,
    detail: `"${ctx.registry.name}" is ${hit.distance} edit(s) away from the popular ${ctx.registry.registry} package "${hit.target}".`,
  }];
}

const NON_REGISTRY_SPEC = /^(git(\+\w+)?:|git@|https?:|github:|gitlab:|bitbucket:|[\w.-]+\/[\w.-]+(#.*)?$)/;

function checkDependencySources(file: ScanFile): Match[] {
  const out: Match[] = [];
  if (file.base === 'package.json') {
    for (const dep of npmDeps(file)) {
      if (dep.spec && NON_REGISTRY_SPEC.test(dep.spec)) {
        out.push({ line: dep.line, snippet: snippet(`"${dep.name}": "${dep.spec}"`), detail: 'Dependency is fetched from a URL / git repository instead of the registry, bypassing registry scanning and immutability.' });
      }
    }
    return out;
  }
  file.lines.forEach((line, i) => {
    if (/^\s*#/.test(line)) return;
    if (/^\s*(-i|--index-url|--extra-index-url|--find-links|-f)\s+\S+/.test(line) && !/pypi\.org|files\.pythonhosted\.org/.test(line)) {
      out.push({ line: i + 1, snippet: snippet(line), detail: 'A custom package index can shadow public package names (dependency confusion).' });
    } else if (/(^|\s|["'])(git\+(https?|ssh)|https?):\/\/\S+/.test(line) && (/^requirements/.test(file.base) || /@\s*(git\+|https?:)/.test(line))) {
      out.push({ line: i + 1, snippet: snippet(line), detail: 'Dependency is installed straight from a URL / git repository.' });
    }
  });
  return out;
}

function checkPth(file: ScanFile): Match[] {
  const out: Match[] = [];
  file.lines.forEach((line, i) => {
    if (/^\s*import\s/.test(line)) out.push({ line: i + 1, snippet: snippet(line), detail: 'Lines starting with "import" in a .pth file are executed on every Python interpreter start.' });
  });
  return out;
}

const pipeSeverity = (file: ScanFile): Severity => (file.kind === 'markdown' && !file.isAgentDoc ? 'medium' : 'high');

export const rules: Rule[] = [
  {
    id: 'SC-001', category, severity: 'medium',
    title: 'npm install lifecycle hook',
    description: 'package.json declares preinstall / install / postinstall (medium) or prepare (low; runs for git and local installs), which run automatically on npm install. Info only when the hook is a routine build command such as tsc or husky.',
    remediation: 'Read the hook and the script it runs. Install with `npm install --ignore-scripts` unless the hook is required and understood.',
    applies: (f) => f.base === 'package.json', check: checkLifecycleHooks, maxPerFile: 4,
  },
  {
    id: 'SC-002', category, severity: 'critical',
    title: 'Dangerous command in install hook',
    description: 'An npm lifecycle hook downloads or executes remote content, runs inline interpreter code, decodes payloads or touches credentials (e.g. `curl … | bash`, `node -e`).',
    remediation: 'Do not install. Remove the hook; nothing an agent skill or MCP server needs requires fetching and running code at install time.',
    applies: (f) => f.base === 'package.json', check: checkDangerousHooks, maxPerFile: 4,
  },
  {
    id: 'SC-003', category, severity: 'high',
    title: 'Install hook runs a risky script',
    description: 'The script file started by an install hook performs network access, process execution or credential access (critical when it reads credentials, pipes downloads to a shell or contacts a suspicious destination).',
    remediation: 'Audit the referenced script line by line, or install with `--ignore-scripts` and run the needed setup manually.',
    checkProject: checkHookScripts,
  },
  {
    id: 'SC-004', category, severity: 'medium',
    title: 'setup.py overrides install commands',
    description: 'setup.py defines custom install / develop / egg_info / build_py command classes, which execute during pip install.',
    remediation: 'Review the custom command\'s run() method; prefer installing a wheel (`pip install --only-binary :all:`) so setup.py never executes.',
    applies: (f) => f.base === 'setup.py', patterns: SETUP_PY_CMDCLASS, maxPerFile: 2,
  },
  {
    id: 'SC-005', category, severity: 'high',
    title: 'setup.py executes code at install time',
    description: 'setup.py performs network requests, exec / eval, payload decoding or spawns processes, all of which run on pip install from source.',
    remediation: 'Do not install from source. Ask for the reason for each call or use a reviewed wheel.',
    applies: (f) => f.base === 'setup.py', patterns: SETUP_PY_RISKY,
  },
  {
    id: 'SC-006', category, severity: 'medium',
    title: 'Custom Python build backend',
    description: 'pyproject.toml points the build at an in-tree backend (backend-path) or an unknown build backend, so project code runs at build / install time.',
    remediation: 'Inspect the backend module before building, or install only prebuilt wheels.',
    applies: (f) => f.base === 'pyproject.toml', check: checkPyprojectBackend,
  },
  {
    id: 'SC-007', category, severity: 'high',
    title: 'Pipe-to-shell download',
    description: 'Remote content is downloaded and piped straight into an interpreter (`curl … | bash`, `wget … | sh`, `iwr … | iex`, `bash <(curl …)`) in a script, Makefile, workflow, build file or instructions. Medium when it only appears in ordinary documentation.',
    remediation: 'Download the script, review it and pin it by checksum before running; never let an agent execute pipe-to-shell one-liners.',
    applies: isText,
    check: (file) => {
      const out: Match[] = [];
      file.lines.forEach((line, i) => {
        const hit = firstMatch(PIPE_TO_SHELL, line);
        if (hit) out.push({ line: i + 1, snippet: snippet(line), severity: pipeSeverity(file), detail: `Matched: ${hit.label}.` });
      });
      return out;
    },
  },
  {
    id: 'SC-008', category, severity: 'medium',
    title: 'Risky CI workflow',
    description: 'A CI workflow leaks secrets to network commands, interpolates untrusted event text into a shell step, or checks out untrusted PR code under pull_request_target.',
    remediation: 'Do not enable the workflow in a fork that has secrets. Pass event data through env vars and never send secrets to curl / wget.',
    applies: (f) => f.kind === 'workflow', patterns: WORKFLOW_PATTERNS, check: checkWorkflow,
  },
  {
    id: 'SC-009', category, severity: 'high',
    title: 'Build script downloads or spawns a shell',
    description: 'build.rs, a Makefile or CMake file runs a shell / downloader or opens network connections automatically at build time (cargo build, make, cmake).',
    remediation: 'Review what is fetched and executed. Build in an isolated container without network access or vendor the artifact.',
    applies: (f) => f.base === 'build.rs' || f.base === 'makefile' || f.base === 'gnumakefile' || f.ext === '.mk' || f.base === 'cmakelists.txt' || f.ext === '.cmake',
    patterns: BUILD_SCRIPT_PATTERNS,
  },
  {
    id: 'SC-010', category, severity: 'high',
    title: 'Possible typosquatted package',
    description: 'A package or dependency name is within a small edit distance of a popular package (curated npm / PyPI list) without being that package.',
    remediation: 'Check the spelling against the official package. If the look-alike is intentional, verify its publisher and source before installing.',
    applies: (f) => f.base === 'package.json' || f.base === 'pyproject.toml' || /^requirements[\w.-]*\.txt$/.test(f.base),
    check: checkTyposquat, checkProject: checkRegistryTyposquat, maxPerFile: 10,
  },
  {
    id: 'SC-011', category, severity: 'medium',
    title: 'Dependency from non-registry source',
    description: 'A dependency is pulled from a git URL, tarball URL or custom package index instead of the public registry.',
    remediation: 'Pin the dependency to a registry release or to a full commit SHA you have reviewed.',
    applies: (f) => f.base === 'package.json' || f.base === 'pyproject.toml' || /^requirements[\w.-]*\.txt$/.test(f.base),
    check: checkDependencySources, maxPerFile: 5,
  },
  {
    id: 'SC-013', category, severity: 'medium',
    title: 'Lifecycle script expansion limit exceeded',
    description: 'An install hook refers to itself (directly or through other scripts) or expands into an excessive chain of commands, so it cannot be fully resolved. Used to loop the installer or to bury a command behind aliases.',
    remediation: 'Open package.json and follow the hook by hand. Do not run it until every script it reaches is accounted for; install with `--ignore-scripts`.',
    applies: (f) => f.base === 'package.json', check: checkExpansionLimit, maxPerFile: 4,
  },
  {
    id: 'SC-012', category, severity: 'high',
    title: 'Python .pth startup hook',
    description: 'A .pth file contains an import line, which Python executes on every interpreter start once the package is installed.',
    remediation: 'Remove the .pth file or confirm exactly what it imports; this is a known persistence technique.',
    applies: (f) => f.ext === '.pth' && isText(f), check: checkPth,
  },
];

export const engine: Engine = { id: category, title: 'Supply chain', rules };
