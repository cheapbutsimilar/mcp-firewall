/** Command line entry point. Exit codes: 0 SAFE, 1 CAUTION, 2 BLOCK, 3 error. */
import { audit, formatAudit } from './agent/audit.js';
import { handlePreToolUse, handleSessionStart } from './agent/hooks.js';
import { ALL_RULES } from './engines/index.js';
import { ScanError } from './errors.js';
import { formatText, rulesMarkdown, rulesText } from './report.js';
import { scan } from './scan.js';
import type { Verdict } from './types.js';
import { VERSION } from './version.js';

export const EXIT_CODES: Record<Verdict, number> = { SAFE: 0, CAUTION: 1, BLOCK: 2 };
export const EXIT_ERROR = 3;

const HELP = `mcp-firewall v${VERSION}
Pre-install security gatekeeper for AI agent skills, MCP servers and repos.
The target is only downloaded and read. It is never executed or installed.

Usage
  mcp-firewall scan <target> [options]   Scan a target and print a verdict
  mcp-firewall audit [options]           Scan every installed skill, plugin and MCP server
  mcp-firewall serve                     Start the stdio MCP server (tool: scan_target)
  mcp-firewall hook <pre-tool-use|session-start>
                                         Claude Code hook handler (reads hook JSON on stdin)
  mcp-firewall rules [--json|--markdown] List all detection rules

Targets
  https://github.com/owner/repo[/tree/<ref>/<subdir>]
  ./local/dir   ./path/to/SKILL.md   ./archive.zip   ./archive.tgz
  npm:<name>[@version]   pypi:<name>[==version]   <bare-name> (npm, then PyPI)

Options
  --json                 Shorthand for --format json
  --format <text|json>   Output format (default: text)
  --verbose, -v          Show descriptions, remediation, info findings, engines
  --offline              Never touch the network (local targets only)
  --project <dir>        audit: also include project-scoped items of <dir> (default: cwd)
  --refresh              audit: ignore the cache and rescan everything
  --no-color             Disable ANSI colours
  --help, -h             Show this help
  --version, -V          Show version

Exit codes
  0 SAFE    1 CAUTION    2 BLOCK    3 error (target could not be scanned)
  audit: worst verdict over all items; anything not verifiable counts as CAUTION

Environment
  GITHUB_TOKEN           Optional; raises the GitHub API rate limit for trust signals
  NODE_USE_ENV_PROXY=1   Make Node honour HTTPS_PROXY (Node 22.21+ / 24+)
`;

interface Args {
  command?: string;
  positionals: string[];
  format: 'text' | 'json' | 'markdown';
  verbose: boolean;
  offline: boolean;
  refresh: boolean;
  project?: string;
  color?: boolean;
  help: boolean;
  version: boolean;
}

export function parseArgs(argv: string[]): Args {
  const args: Args = { positionals: [], format: 'text', verbose: false, offline: false, refresh: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--') {
      args.positionals.push(...argv.slice(i + 1));
      break;
    } else if (a === '--json') args.format = 'json';
    else if (a === '--markdown') args.format = 'markdown';
    else if (a === '--format' || a.startsWith('--format=')) {
      const value = a.includes('=') ? a.slice(a.indexOf('=') + 1) : argv[++i];
      if (value !== 'text' && value !== 'json') throw new ScanError(`--format must be "text" or "json" (got "${value ?? ''}").`);
      args.format = value;
    } else if (a === '--verbose' || a === '-v') args.verbose = true;
    else if (a === '--offline') args.offline = true;
    else if (a === '--refresh') args.refresh = true;
    else if (a === '--project' || a.startsWith('--project=')) {
      const value = a.includes('=') ? a.slice(a.indexOf('=') + 1) : argv[++i];
      if (!value) throw new ScanError('--project needs a directory.');
      args.project = value;
    }
    else if (a === '--no-color') args.color = false;
    else if (a === '--color') args.color = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--version' || a === '-V') args.version = true;
    else if (a.startsWith('-') && a.length > 1) throw new ScanError(`Unknown option: ${a}`);
    else if (!args.command) args.command = a;
    else args.positionals.push(a);
  }
  return args;
}

export async function main(argv: string[]): Promise<number> {
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`error: ${(err as Error).message}\n\n${HELP}`);
    return EXIT_ERROR;
  }
  if (args.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (args.help || !args.command) {
    process.stdout.write(HELP);
    return args.help ? 0 : EXIT_ERROR;
  }

  if (args.command === 'serve') {
    // Loaded lazily: the MCP SDK is only needed for `serve`, and hooks must start fast.
    const { startStdioServer } = await import('./mcp-server.js');
    await startStdioServer({ offline: args.offline, githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN });
    return -1; // keep the process alive; the transport owns stdin/stdout
  }

  if (args.command === 'hook') {
    return runHook(args.positionals[0], args.offline);
  }

  if (args.command === 'audit') {
    try {
      const result = await audit({ projectDir: args.project ?? process.cwd(), offline: args.offline || process.env.MCP_FIREWALL_OFFLINE === '1', refresh: args.refresh, githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN });
      process.stdout.write(args.format === 'json' ? `${JSON.stringify(result, null, 2)}\n` : formatAudit(result));
      return EXIT_CODES[result.verdict];
    } catch (err) {
      process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
      return EXIT_ERROR;
    }
  }

  if (args.command === 'rules') {
    if (args.format === 'json') {
      const rules = ALL_RULES.map(({ id, category, severity, agentDocSeverity, title, description, remediation }) => ({ id, category, severity, ...(agentDocSeverity ? { agentDocSeverity } : {}), title, description, remediation }));
      process.stdout.write(`${JSON.stringify({ count: rules.length, rules }, null, 2)}\n`);
    } else if (args.format === 'markdown') {
      process.stdout.write(`${rulesMarkdown()}\n`);
    } else {
      process.stdout.write(`${rulesText()}\n\n${ALL_RULES.length} rules\n`);
    }
    return 0;
  }

  if (args.command !== 'scan') {
    process.stderr.write(`error: unknown command "${args.command}"\n\n${HELP}`);
    return EXIT_ERROR;
  }
  const target = args.positionals[0];
  if (!target || args.positionals.length > 1) {
    process.stderr.write('error: scan expects exactly one <target>\n');
    return EXIT_ERROR;
  }

  try {
    const result = await scan(target, { offline: args.offline, githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN });
    if (args.format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      const color = args.color ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
      process.stdout.write(formatText(result, { verbose: args.verbose, color }));
    }
    return EXIT_CODES[result.verdict];
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (args.format === 'json') {
      process.stdout.write(`${JSON.stringify({ tool: 'mcp-firewall', version: VERSION, error: message, verdict: null }, null, 2)}\n`);
    }
    process.stderr.write(`error: ${message}\n`);
    if (!(err instanceof ScanError) && args.verbose && err instanceof Error && err.stack) process.stderr.write(`${err.stack}\n`);
    return EXIT_ERROR;
  }
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Hook entry point. A broken hook must not wedge the user's session, so internal errors
 * are reported on stderr with exit code 1 (non-blocking) instead of 2 (blocking).
 */
export async function runHook(event: string | undefined, offline: boolean, stdin: () => Promise<string> = readStdin): Promise<number> {
  if (event !== 'pre-tool-use' && event !== 'session-start') {
    process.stderr.write('error: hook expects "pre-tool-use" or "session-start"\n');
    return EXIT_ERROR;
  }
  try {
    const raw = await stdin();
    const input = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const opts = { offline: offline || process.env.MCP_FIREWALL_OFFLINE === '1', githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN };
    const out = event === 'pre-tool-use' ? await handlePreToolUse(input, opts) : await handleSessionStart(input, opts);
    if (out.stdout) process.stdout.write(`${out.stdout}\n`);
    return 0;
  } catch (err) {
    process.stderr.write(`mcp-firewall hook error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}
