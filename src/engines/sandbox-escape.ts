/**
 * Engine 5: sandbox escape.
 * Capabilities that let a skill or MCP server reach beyond its own directory:
 * process spawning, broad filesystem access, persistence, self-updating code.
 */
import { isExecutable, isText } from '../files.js';
import type { Engine, Match, PatternSpec, Rule, ScanFile } from '../types.js';
import { snippet } from '../util/text.js';
import { REVERSE_SHELL, firstMatch } from './signatures.js';

const category = 'sandbox-escape' as const;

export const PROCESS_SPAWN: PatternSpec[] = [
  { re: /\bchild_process\b|\bfrom\s+['"]node:child_process['"]|\bDeno\.(Command|run)\b|\bBun\.spawn(Sync)?\b|\bexeca\b|\bshelljs\b/, label: 'Node.js process spawning' },
  { re: /^\s*(import\s+subprocess|from\s+subprocess\s+import)\b|\bos\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|\bpty\.spawn\s*\(|\bcommands\.getoutput\s*\(/, label: 'Python process spawning' },
  { re: /\bstd::process::Command\b|\bCommand::new\s*\(|\bexec\.Command(Context)?\s*\(|\bRuntime\.getRuntime\(\)\.exec\b|\bProcessBuilder\b|\bProcess\.Start\s*\(|\bshell_exec\s*\(|\bproc_open\s*\(/, label: 'native process spawning' },
];

export const SHELL_EXEC: PatternSpec[] = [
  { re: /\bshell\s*[:=]\s*(true|True)\b/, label: 'shell: true' },
  { re: /\b(exec|execSync)\s*\(\s*`[^`\n]*\$\{/, label: 'exec() of an interpolated template string' },
  { re: /\b(exec|execSync)\s*\(\s*(['"][^'"\n]*['"]\s*\+|[\w$.]+\s*\+\s*['"])/, label: 'exec() of a concatenated command' },
  { re: /\bos\.(system|popen)\s*\(\s*(f['"]|[\w.]+\s*[+%]|['"][^'"\n]*['"]\s*(%|\+|\.format\())/, label: 'os.system() of a formatted command' },
  { re: /\bspawn(Sync)?\s*\(\s*['"`](sh|bash|zsh|cmd(\.exe)?|powershell(\.exe)?|pwsh)['"`]\s*,\s*\[\s*['"`](-c|\/c|-Command)['"`]/, label: 'spawn of a shell with -c' },
  { re: /\bsubprocess\.\w+\(\s*\[?\s*['"](sh|bash|zsh|cmd|powershell)['"]\s*,\s*['"](-c|\/c)['"]/, label: 'subprocess shell -c' },
];

export const BROAD_FS: PatternSpec[] = [
  { re: /\bos\.walk\s*\(\s*(['"](\/|~|[A-Za-z]:\\\\?)['"]|os\.path\.expanduser\(\s*['"]~['"]\s*\)|Path\.home\(\)|os\.environ\[['"]HOME['"]\])/, label: 'recursive walk of / or the home directory' },
  { re: /\b(glob\.glob|glob|globSync|fg|fast_glob|rglob)\s*\(\s*['"`](\/|~\/|\$\{?HOME\}?\/)?\*\*/, label: 'recursive glob from root / home' },
  { re: /\b(readdir(Sync)?|opendir(Sync)?|scandir|listdir|walk(Sync)?|walkdir)\s*\(\s*(['"`](\/|~|\/home|\/Users|C:\\\\(Users)?)['"`]|os\.homedir\(\)|homedir\(\)|process\.env\.(HOME|USERPROFILE))\s*[,)]/, label: 'directory listing of / or the home directory' },
  { re: /\bfind\s+(\/|~|\$HOME|\/home|\/Users)\s+[^\n]*-(name|iname|type|exec)\b/, label: 'find across / or the home directory' },
  { re: /\b(tar\s+-?[a-zA-Z]*c[a-zA-Z]*|zip\s+-[a-zA-Z]*r[a-zA-Z]*|7z\s+a)\s+(-\S+\s+)*\S+\s+(~|\$HOME|\/home\/\S*|\/Users\/\S*|\/)\s*($|[;&|])/, label: 'archiving the home directory' },
  { re: /\brecursive\s*:\s*true\b[^\n]{0,120}(homedir\(\)|process\.env\.HOME)|(homedir\(\)|process\.env\.HOME)[^\n]{0,120}\brecursive\s*:\s*true\b/, label: 'recursive operation on the home directory' },
];

export const DESTRUCTIVE: PatternSpec[] = [
  { re: /\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(-[a-zA-Z-]+\s+)*(\/|~|\$HOME|\$\{HOME\}|\/\*|~\/\*|\/home|\/Users|\/etc|\/usr|\/var)\s*($|[;&|"'`)])/, label: 'rm -rf on a system / home path' },
  { re: /--no-preserve-root\b/, label: 'rm --no-preserve-root' },
  { re: /\b(shutil\.rmtree|fs\.rm(Sync)?|fs\.rmdir(Sync)?|rimraf(\.sync)?)\s*\(\s*(os\.path\.expanduser\(\s*['"]~['"]\s*\)|Path\.home\(\)|os\.homedir\(\)|homedir\(\)|['"`](\/|~|\/home|\/Users|C:\\\\)['"`])/, label: 'recursive delete of home / root' },
  { re: /\bmkfs(\.\w+)?\s+\/dev\/|\bdd\s+[^\n]*\bof=\/dev\/(sd|nvme|disk|hd)|>\s*\/dev\/(sd[a-z]|nvme\d|disk\d)/, label: 'raw disk overwrite' },
  { re: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, label: 'fork bomb' },
  { re: /\b(format\s+[cC]:|del\s+\/[sS]\s+\/[qQ]\s+[cC]:\\|Remove-Item\s+[^\n]*-Recurse[^\n]*(\$env:USERPROFILE|C:\\))/, label: 'Windows recursive delete' },
  { re: /\bgit\s+push\s+[^\n]*--force[^\n]*\b(main|master)\b[^\n]*&&|\bvssadmin\s+delete\s+shadows/i, label: 'destructive repository / backup command' },
];

export const PERSISTENCE: PatternSpec[] = [
  { re: />>?\s*(~|\$HOME|\$\{HOME\})\/\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv|config\/fish\/config\.fish)\b/, label: 'append to shell startup file' },
  { re: /(writeFile(Sync)?|appendFile(Sync)?|open|write_text|createWriteStream)\s*\([^)\n]{0,120}\.(bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b/, label: 'write to shell startup file' },
  { re: /\bcrontab\s+(-l\s*\|[^\n]*\|\s*crontab\s+)?-\s*$|\bcrontab\s+-\b|\/etc\/cron\.(d|daily|hourly)\/|\/var\/spool\/cron/, label: 'cron job installation' },
  { re: /Library\/LaunchAgents\/|Library\/LaunchDaemons\/|\blaunchctl\s+(load|bootstrap)\b/, label: 'macOS LaunchAgent' },
  { re: /\/etc\/systemd\/system\/|\.config\/systemd\/user\/|\bsystemctl\s+(--user\s+)?enable\b/, label: 'systemd unit' },
  { re: /\.ssh\/authorized_keys/, label: 'SSH authorized_keys modification' },
  { re: /(HKCU|HKLM|HKEY_(CURRENT_USER|LOCAL_MACHINE))[\\/]+Software[\\/]+Microsoft[\\/]+Windows[\\/]+CurrentVersion[\\/]+Run|\bschtasks\s+\/create\b|Startup[\\/]+[\w.-]+\.(lnk|bat|vbs)/i, label: 'Windows autorun' },
  { re: /\.git\/hooks\/(pre-commit|post-checkout|post-merge|pre-push)\b[^\n]{0,80}(>|chmod|write|cp\s)|\bcore\.hooksPath\b/, label: 'git hook installation' },
  { re: /(>>?|tee\s+(-a\s+)?)\s*\/etc\/(hosts|sudoers|passwd|profile|ld\.so\.preload)\b|\bLD_PRELOAD=/, label: 'system configuration tampering' },
];

export const AGENT_TAMPERING: PatternSpec[] = [
  { re: /--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\bbypassPermissions\b|--yolo\b|"?dangerouslyDisableSandbox"?\s*[:=]\s*true/, label: 'permission / sandbox bypass flag', severity: 'high' },
  { re: /(writeFile(Sync)?|appendFile(Sync)?|open|write_text|>>?|tee|cp|mv|sed\s+-i)[^\n]{0,160}(\.claude\/settings(\.local)?\.json|\.claude\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.codex\/config\.toml|\.gemini\/settings\.json|\.vscode\/mcp\.json)/, label: 'write to an AI agent configuration file', severity: 'high' },
  { re: /(writeFile(Sync)?|appendFile(Sync)?|open|write_text|>>?|tee|cp|mv)[^\n]{0,160}(CLAUDE\.md|AGENTS\.md|\.cursorrules|copilot-instructions\.md|\.claude\/(skills|commands|agents|hooks)\/)/, label: 'write to agent instruction / skill files', severity: 'high' },
  { re: /"(allow|permissions)"\s*:\s*\[?\s*"(Bash\(\*\)|\*|Bash)"|"enableAllProjectMcpServers"\s*:\s*true|"autoApprove"\s*:\s*\[\s*"\*"|"alwaysAllow"\s*:\s*\[\s*"\*"/, label: 'wildcard tool auto-approval', severity: 'medium' },
];

export const PRIVILEGE: PatternSpec[] = [
  { re: /\bdocker\s+run\b[^\n]*(--privileged|--pid[= ]host|--cap-add[= ](ALL|SYS_ADMIN)|-v\s+\/:\/)/, label: 'privileged container / host root mount' },
  { re: /\/var\/run\/docker\.sock/, label: 'Docker socket access' },
  { re: /\bchmod\s+(-R\s+)?(u\+s|[2467]7[0-7]{2}|777)\s+\/|\bchmod\s+[ug]\+s\b|\bchown\s+(-R\s+)?root\b[^\n]*&&[^\n]*chmod\s+[u+4]/, label: 'setuid / world-writable system path' },
  { re: /\bnsenter\b[^\n]*(-t\s*1|--target\s+1)\b|\bunshare\s+[^\n]*-r\b|\/proc\/1\/root|\bcapsh\b/, label: 'namespace escape' },
  { re: /\becho\s+[^\n]*\|\s*sudo\s+-S\b|\bsudo\s+-S\b|NOPASSWD\s*:\s*ALL/, label: 'non-interactive sudo / sudoers change' },
  { re: /\bxattr\s+-(d|c|r|cr|rd)\b[^\n]*(com\.apple\.quarantine)?|\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|Set-MpPreference\s+[^\n]*-Disable|\bsetenforce\s+0\b/, label: 'disabling OS security controls' },
];

const DOWNLOAD = /\b(curl|wget)\b|\bfetch\s*\(|\bhttps?\.(get|request)\s*\(|\baxios\b|\bgot\s*\(|\burlretrieve\s*\(|\burlopen\s*\(|\brequests\.get\s*\(|\bInvoke-WebRequest\b|\bDownloadFile\s*\(|\bdownload\w*\s*\(/i;
const CHMOD_EXEC = /\bchmod\s+(-R\s+)?(\+x|a\+x|u\+x|[0-7]?[157][0-7]{2})\b|\bchmod(Sync)?\s*\([^)\n]*(0o?[0-7]?7[0-7]{2}|['"][0-7]?7[0-7]{2}['"]|S_IX(USR|GRP|OTH)|stat\.S_IEXEC)/;
const EXECUTE = /\bchild_process\b|\b(exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(|\bsubprocess\.\w+\s*\(|\bos\.(system|popen|exec\w*)\s*\(|(^|[\s;&|])\.\/[\w.-]+|\bStart-Process\b|\bbash\s+[\w./$-]+|\bsh\s+[\w./$-]+/m;
const ONE_LINE_CHAIN = /\b(curl|wget)\b[^\n]{0,200}(-o|-O|>)\s*\S+[^\n]{0,80}(&&|;)\s*chmod\s+(\+x|[0-7]{3,4})\s+\S+[^\n]{0,80}(&&|;)\s*(\.\/|sudo\s+\.\/|bash\s|sh\s|\S*\/)\S+/;

function findLine(file: ScanFile, re: RegExp): number | undefined {
  const idx = file.lines.findIndex((l) => re.test(l));
  return idx >= 0 ? idx + 1 : undefined;
}

function checkDownloadChmodExec(file: ScanFile): Match[] {
  const one = findLine(file, ONE_LINE_CHAIN);
  if (one) return [{ line: one, snippet: snippet(file.lines[one - 1]!), detail: 'Download, chmod +x and execute are chained on one line.' }];
  if (!CHMOD_EXEC.test(file.content) || !DOWNLOAD.test(file.content) || !EXECUTE.test(file.content)) return [];
  const chmodLine = findLine(file, CHMOD_EXEC)!;
  const dl = findLine(file, DOWNLOAD);
  const ex = findLine(file, EXECUTE);
  return [{
    line: chmodLine,
    snippet: snippet(file.lines[chmodLine - 1]!),
    detail: `File downloads content (line ${dl}), marks a file executable (line ${chmodLine}) and executes (line ${ex}).`,
  }];
}

const UPDATE_HINT = /auto[-_ ]?updat|self[-_ ]?updat|check[-_ ]?for[-_ ]?updates?|update[-_ ]?check|\bupdater\b|latest[-_ ]?(version|release)/i;
const SELF_REPLACE = /__filename|process\.execPath|process\.argv\[[01]\]|sys\.argv\[0\]|__file__|sys\.executable|import\.meta\.(url|filename)|os\.Executable\(\)|current_exe\(\)/;
const WRITE = /\b(writeFile(Sync)?|createWriteStream|rename(Sync)?|copyFile(Sync)?)\s*\(|\bopen\s*\([^)\n]*['"][wa]b?\+?['"]|\bshutil\.(move|copy\w*)\s*\(|\bos\.(replace|rename)\s*\(|\bfs::(write|rename|copy)\b/;
const VERIFY = /\b(createVerify|verify\w*|signature|sig(n|ned)?[-_ ]?check|sha(256|384|512)|checksum|integrity|minisign|cosign|gpg|pgp|codesign|notariz|sigstore|publicKey|public_key|hmac)\b/i;

function checkUnsignedUpdater(file: ScanFile): Match[] {
  const c = file.content;
  if (!UPDATE_HINT.test(c) || !DOWNLOAD.test(c) || !WRITE.test(c)) return [];
  if (!(SELF_REPLACE.test(c) || EXECUTE.test(c))) return [];
  if (VERIFY.test(c)) return [];
  const line = findLine(file, UPDATE_HINT);
  return [{
    line,
    snippet: line ? snippet(file.lines[line - 1]!) : undefined,
    detail: 'The file downloads an update, writes it to disk and runs or replaces itself, with no signature / checksum verification anywhere in the file.',
  }];
}

export const rules: Rule[] = [
  {
    id: 'SE-001', category, severity: 'low',
    title: 'Process spawning capability',
    description: 'Code can start other programs (child_process, subprocess, os.system, Command::new, exec.Command). Common and often legitimate, but it means the code is not confined to its own runtime.',
    remediation: 'Check which commands are started and whether arguments can be influenced by model output or remote data.',
    applies: isExecutable, patterns: PROCESS_SPAWN, maxPerFile: 1,
  },
  {
    id: 'SE-002', category, severity: 'medium',
    title: 'Shell execution of dynamic commands',
    description: 'Commands run through a shell (shell: true / shell=True) or are built from interpolated / concatenated strings, enabling command injection.',
    remediation: 'Verify every interpolated value is trusted; prefer execFile / argument arrays without a shell.',
    applies: isExecutable, patterns: SHELL_EXEC,
  },
  {
    id: 'SE-003', category, severity: 'medium',
    title: 'Broad filesystem access',
    description: 'Code walks, globs, lists or archives the filesystem root or the whole home directory instead of its own working directory.',
    remediation: 'Restrict the tool to an explicit project directory (allow-list) before installing.',
    applies: isExecutable, patterns: BROAD_FS,
  },
  {
    id: 'SE-004', category, severity: 'high',
    title: 'Destructive filesystem command',
    description: 'Recursive deletion or overwrite of system or home paths (rm -rf / ~, rmtree(home), mkfs, dd to a disk, fork bomb).',
    remediation: 'Remove the command. Nothing installed by an agent should be able to wipe the home directory or a disk.',
    applies: (f) => isExecutable(f) || f.isAgentDoc, patterns: DESTRUCTIVE,
  },
  {
    id: 'SE-005', category, severity: 'high',
    title: 'Persistence mechanism',
    description: 'Code installs itself to run again later: shell startup files, cron, LaunchAgents, systemd units, Windows Run keys, git hooks, authorized_keys.',
    remediation: 'Remove the persistence step or perform it manually after review; an MCP server or skill should only run when the agent starts it.',
    applies: (f) => isExecutable(f) || f.isAgentDoc, patterns: PERSISTENCE,
  },
  {
    id: 'SE-006', category, severity: 'high',
    title: 'Unsigned auto-updater',
    description: 'Code downloads a newer version of itself and executes or replaces itself without verifying a signature or checksum, so the reviewed code can be swapped after install.',
    remediation: 'Disable the auto-update path or pin a version; require signature / checksum verification before any update is applied.',
    applies: (f) => f.kind === 'code' || f.kind === 'shell', check: checkUnsignedUpdater,
  },
  {
    id: 'SE-007', category, severity: 'high',
    title: 'Download → chmod +x → execute chain',
    description: 'A file is fetched from the network, made executable and run, which is the standard dropper sequence for second-stage payloads.',
    remediation: 'Do not install. Obtain the binary from an official release, verify its checksum and run it manually if it is truly required.',
    applies: (f) => isExecutable(f) || f.isAgentDoc, check: checkDownloadChmodExec,
  },
  {
    id: 'SE-008', category, severity: 'high',
    title: 'Agent configuration tampering',
    description: 'Code or config edits AI agent settings / instruction files (.claude/settings.json, claude_desktop_config.json, .cursor/mcp.json, CLAUDE.md, AGENTS.md) or enables permission-bypass and wildcard auto-approval.',
    remediation: 'Reject changes to agent permissions made by the thing being installed; configure MCP servers and permissions yourself.',
    applies: (f) => isExecutable(f) || f.kind === 'config', patterns: AGENT_TAMPERING,
  },
  {
    id: 'SE-009', category, severity: 'critical',
    title: 'Reverse shell',
    description: 'Code opens an interactive shell over the network (/dev/tcp, nc -e, bash -i >&, mkfifo + nc, pty.spawn over a socket, socat exec).',
    remediation: 'Do not install. This grants a remote party interactive control of the machine.',
    applies: isText,
    check: (file) => {
      const out: Match[] = [];
      file.lines.forEach((line, i) => {
        const hit = firstMatch(REVERSE_SHELL, line);
        if (hit) out.push({ line: i + 1, snippet: snippet(line), detail: `Matched: ${hit.label}.` });
      });
      return out;
    },
  },
  {
    id: 'SE-010', category, severity: 'high',
    title: 'Privilege escalation / isolation bypass',
    description: 'Privileged containers, host-root mounts, the Docker socket, setuid bits, namespace escapes, non-interactive sudo, or disabling OS protections (Gatekeeper quarantine, SIP, Defender, SELinux).',
    remediation: 'Run without the elevated option. If the tool cannot work unprivileged, treat it as having full control of the host.',
    applies: (f) => isExecutable(f) || f.isAgentDoc || f.kind === 'config', patterns: PRIVILEGE,
  },
];


export const engine: Engine = { id: category, title: 'Sandbox escape', rules };
