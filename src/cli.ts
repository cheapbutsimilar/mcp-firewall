/** Command line entry point. Exit codes: 0 SAFE, 1 CAUTION, 2 BLOCK, 3 error. */
import { ALL_RULES } from './engines/index.js';
import { ScanError } from './errors.js';
import { startStdioServer } from './mcp-server.js';
import { formatText, rulesMarkdown, rulesText } from './report.js';
import { scan } from './scan.js';
import type { Verdict } from './types.js';
import { VERSION } from './version.js';

export const EXIT_CODES: Record<Verdict, number> = { SAFE: 0, CAUTION: 1, BLOCK: 2 };
export const EXIT_ERROR = 3;

/**
 * Where the CLI writes. Injected so a test can capture output without
 * replacing process.stdout, which would also swallow the test runner's own
 * result stream.
 */
export interface CliIo {
  out: (text: string) => void;
  err: (text: string) => void;
  /** Whether stdout is a terminal, which decides the default for colour. */
  isTty: boolean;
}

const processIo: CliIo = {
  out: (text) => void process.stdout.write(text),
  err: (text) => void process.stderr.write(text),
  isTty: Boolean(process.stdout.isTTY),
};

const HELP = `mcp-firewall v${VERSION}
Pre-install security gatekeeper for AI agent skills, MCP servers and repos.
The target is only downloaded and read. It is never executed or installed.

Usage
  mcp-firewall scan <target> [options]   Scan a target and print a verdict
  mcp-firewall serve                     Start the stdio MCP server (tool: scan_target)
  mcp-firewall rules [--json|--markdown] List all detection rules

Targets
  https://github.com/owner/repo[/tree/<ref>/<subdir>]
  ./local/dir   ./path/to/SKILL.md
  npm:<name>[@version]   pypi:<name>[==version]   <bare-name> (npm, then PyPI)

Options
  --json                 Shorthand for --format json
  --format <text|json>   Output format (default: text)
  --verbose, -v          Show descriptions, remediation, info findings, engines
  --offline              Never touch the network (local targets only)
  --no-color             Disable ANSI colours
  --help, -h             Show this help
  --version, -V          Show version

Exit codes
  0 SAFE    1 CAUTION    2 BLOCK    3 error (target could not be scanned)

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
  color?: boolean;
  help: boolean;
  version: boolean;
}

export function parseArgs(argv: string[]): Args {
  const args: Args = { positionals: [], format: 'text', verbose: false, offline: false, help: false, version: false };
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

export async function main(argv: string[], io: CliIo = processIo): Promise<number> {
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    io.err(`error: ${(err as Error).message}\n\n${HELP}`);
    return EXIT_ERROR;
  }
  if (args.version) {
    io.out(`${VERSION}\n`);
    return 0;
  }
  if (args.help || !args.command) {
    io.out(HELP);
    return args.help ? 0 : EXIT_ERROR;
  }

  if (args.command === 'serve') {
    await startStdioServer({ offline: args.offline, githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN });
    return -1; // keep the process alive; the transport owns stdin/stdout
  }

  if (args.command === 'rules') {
    if (args.format === 'json') {
      const rules = ALL_RULES.map(({ id, category, severity, agentDocSeverity, title, description, remediation }) => ({ id, category, severity, ...(agentDocSeverity ? { agentDocSeverity } : {}), title, description, remediation }));
      io.out(`${JSON.stringify({ count: rules.length, rules }, null, 2)}\n`);
    } else if (args.format === 'markdown') {
      io.out(`${rulesMarkdown()}\n`);
    } else {
      io.out(`${rulesText()}\n\n${ALL_RULES.length} rules\n`);
    }
    return 0;
  }

  if (args.command !== 'scan') {
    io.err(`error: unknown command "${args.command}"\n\n${HELP}`);
    return EXIT_ERROR;
  }
  const target = args.positionals[0];
  if (!target || args.positionals.length > 1) {
    io.err('error: scan expects exactly one <target>\n');
    return EXIT_ERROR;
  }

  try {
    const result = await scan(target, { offline: args.offline, githubToken: process.env.GITHUB_TOKEN || process.env.GH_TOKEN });
    if (args.format === 'json') {
      io.out(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      const color = args.color ?? (io.isTty && !process.env.NO_COLOR);
      io.out(formatText(result, { verbose: args.verbose, color }));
    }
    return EXIT_CODES[result.verdict];
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (args.format === 'json') {
      io.out(`${JSON.stringify({ tool: 'mcp-firewall', version: VERSION, error: message, verdict: null }, null, 2)}\n`);
    }
    io.err(`error: ${message}\n`);
    if (!(err instanceof ScanError) && args.verbose && err instanceof Error && err.stack) io.err(`${err.stack}\n`);
    return EXIT_ERROR;
  }
}
