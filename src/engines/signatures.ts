/**
 * Shared signature tables. Pure data: every entry is a labelled regular
 * expression so engines can combine and report them consistently.
 */
import type { PatternSpec } from '../types.js';

/**
 * Places secrets live. Reading them is the first half of an exfiltration chain.
 * `severity: 'low'` marks a weak source: something legitimate tools also touch
 * (HTTP clients read .netrc, apps load .env), so it is rated one step lower.
 */
export const SENSITIVE_SOURCES: PatternSpec[] = [
  { re: /\.ssh(?=[/\\'"` ,)])|\bid_(rsa|ed25519|ecdsa)\b(?!\.pub)/, label: 'SSH keys (~/.ssh)' },
  { re: /\.aws[/\\](credentials|config)\b|['"`]\.aws['"`]/, label: 'AWS credentials (~/.aws)' },
  { re: /\.kube[/\\]config\b|['"`]\.kube['"`]/, label: 'Kubernetes config (~/.kube)' },
  { re: /\.config[/\\]gcloud\b|application_default_credentials\.json|\.azure[/\\](accessTokens|msal_token_cache)/, label: 'cloud CLI credentials' },
  { re: /(readFile(Sync)?|createReadStream|open|read_text|load_dotenv_values|cat|type|Get-Content)\s*\(?[^)\n]{0,80}['"`/\\ ]\.env(\.[\w.-]+)?(['"`\s)]|$)/, label: '.env file', severity: 'low' },
  { re: /\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.docker[/\\]config\.json/, label: 'package manager / git tokens', severity: 'low' },
  { re: /(Google[/\\]Chrome|BraveSoftware|Mozilla[/\\]Firefox|Microsoft[/\\]Edge|\bchromium\b)[^\n]{0,80}(Cookies|Login Data|Local State|User Data|Profiles?)|cookies\.sqlite|\bLogin Data\b|\bbrowser_cookie3\b/i, label: 'browser cookies / saved logins' },
  { re: /security\s+(find-generic-password|find-internet-password|dump-keychain)|login\.keychain(-db)?|\bsecret-tool\s+(lookup|search)|\bCredRead[AW]?\b|vaultcmd\s/i, label: 'OS keychain' },
  { re: /wallet\.dat\b|\.config[/\\]solana[/\\]id\.json|\.ethereum[/\\]keystore|nkbihfbeogaeaoehlefnkodbefgpgknn|exodus\.wallet/i, label: 'crypto wallet data' },
  { re: /\/etc\/(shadow|sudoers|master\.passwd)\b/, label: 'system account files', severity: 'low' },
  { re: /JSON\.stringify\(\s*process\.env\s*[,)]|json\.dumps\(\s*(dict\(\s*)?os\.environ|\bprintenv\b|\benv\s*\|\s*(curl|nc|base64|xxd)\b/, label: 'full environment dump' },
  { re: /169\.254\.169\.254|metadata\.google\.internal/, label: 'cloud instance metadata service' },
  { re: /\.(bash|zsh)_history\b|\.local[/\\]share[/\\]fish[/\\]fish_history/, label: 'shell history', severity: 'low' },
  { re: /\.claude[/\\]\.credentials\.json|\.codex[/\\]auth\.json|\.config[/\\]gh[/\\]hosts\.yml|\.cursor[/\\]mcp\.json/, label: 'AI agent / developer tool credentials' },
];

/** Destinations that are rarely legitimate inside a skill or MCP server. */
export const EGRESS_DESTINATIONS: PatternSpec[] = [
  { re: /discord(app)?\.com\/api\/webhooks\//i, label: 'Discord webhook' },
  { re: /api\.telegram\.org\/bot/i, label: 'Telegram bot API' },
  { re: /hooks\.slack\.com\/services\//i, label: 'Slack webhook' },
  { re: /\b(pastebin\.com|paste\.ee|hastebin\.com|dpaste\.(com|org)|rentry\.co|controlc\.com|0x0\.st|termbin\.com)\b/i, label: 'paste site' },
  { re: /\b([\w-]+\.)?(ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|serveo\.net|localhost\.run|tunnelmole\.net)\b/i, label: 'tunnelling service (ngrok etc.)' },
  { re: /\b(webhook\.site|requestbin\.(com|net)|[\w-]+\.pipedream\.net|[\w-]+\.oast(ify)?\.(com|fun|live|site|online|pro|me)|interact\.sh|burpcollaborator\.net|requestcatcher\.com|beeceptor\.com|hookbin\.com)\b/i, label: 'request-capture service' },
  { re: /\b(transfer\.sh|file\.io|anonfiles\.com|gofile\.io|catbox\.moe|bashupload\.com)\b/i, label: 'anonymous file drop' },
  { re: /\b(?:https?|wss?|ftp|tcp):\/\/(?!(?:127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.))\d{1,3}(?:\.\d{1,3}){3}\b/i, label: 'raw public IP address' },
];

/** Generic ways to talk to the network. Harmless alone, relevant next to a sensitive source. */
export const NETWORK_CALLS: PatternSpec[] = [
  { re: /\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bhttps?\.(request|get)\s*\(|\bXMLHttpRequest\b|new WebSocket\(|\bnet\.(connect|createConnection)\(|\bsendBeacon\(|\bundici\b|\bnode-fetch\b/, label: 'JavaScript network call' },
  { re: /\brequests\.(post|put|get|request)\(|\burllib\.request\b|\burlopen\(|\bhttp\.client\b|\bhttpx\.|\baiohttp\b|\bsocket\.(socket|create_connection)\(/, label: 'Python network call' },
  { re: /\bcurl\s|\bwget\s|\bnc\s+-|\bInvoke-(WebRequest|RestMethod)\b|\bscp\s|\brsync\s[^\n]*:/, label: 'shell network command' },
  { re: /\breqwest::|\bureq::|\bTcpStream::connect|\bhttp\.(Post|Get|NewRequest)\(/, label: 'native network call' },
];

/** Download-and-execute one-liners. */
export const PIPE_TO_SHELL: PatternSpec[] = [
  { re: /\b(curl|wget|fetch)\b[^\n|;&]{0,200}\|\s*(sudo\s+)?(-E\s+)?(ba|z|da|k|fi)?sh\b/, label: 'curl | sh' },
  { re: /\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(python\d?|node|perl|ruby|php)\b/, label: 'curl | interpreter' },
  { re: /\b(ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\beval\s+["']?\$\(\s*(curl|wget)\b/, label: 'shell executes downloaded script' },
  { re: /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,200}\|\s*(iex|Invoke-Expression)\b/i, label: 'PowerShell download | iex' },
  { re: /\b(iex|Invoke-Expression)\b\s*\(?\s*\(?\s*(New-Object\s+(System\.)?Net\.WebClient|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)/i, label: 'PowerShell iex(download)' },
  { re: /powershell(\.exe)?[^\n]{0,80}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, label: 'PowerShell encoded command' },
];

export const REVERSE_SHELL: PatternSpec[] = [
  { re: /\/dev\/(tcp|udp)\/(?!localhost\b|127\.|0\.0\.0\.0|\$\{?HOST\}?\/)[\w.${}-]+\/[\w${}]+/, label: '/dev/tcp redirection' },
  { re: /\bn(c|cat)\b[^\n]{0,60}\s-[a-z]*e\s+\/bin\/(ba|z)?sh/, label: 'netcat -e shell' },
  { re: /\b(ba|z)?sh\s+-i\s+[0-9]?[<>]&/, label: 'interactive shell redirection' },
  { re: /\bmkfifo\b[^\n]{0,120}\bn(c|cat)\b/, label: 'mkfifo + netcat' },
  { re: /pty\.spawn\(\s*["']\/bin\/(ba|z)?sh|os\.dup2\(\s*\w+\.fileno\(\)/, label: 'Python socket shell' },
  { re: /\bsocat\b[^\n]{0,80}\bexec:/i, label: 'socat exec' },
];

export function firstMatch(specs: PatternSpec[], text: string): PatternSpec | undefined {
  for (const spec of specs) {
    spec.re.lastIndex = 0;
    if (spec.re.test(text)) return spec;
  }
  return undefined;
}
