/** GitHub targets: tarball download via codeload and repository metadata via the REST API. */
import { ScanError } from '../errors.js';
import type { GitHubMeta, ScanOptions } from '../types.js';
import { extractTarball, type Extracted } from './archive.js';
import { HttpError, type Http } from './http.js';

export interface GitHubDownload extends Extracted {
  ref: string;
  subdir: string;
}

/**
 * Downloads the repository tarball. Because refs may contain slashes
 * (/tree/feature/x/sub/dir), candidate split points are tried in order.
 */
export async function downloadGitHub(http: Http, owner: string, repo: string, rest: string[]): Promise<GitHubDownload> {
  const candidates: Array<{ ref: string; subdir: string }> = [];
  if (rest.length === 0) candidates.push({ ref: 'HEAD', subdir: '' });
  for (let i = 1; i <= Math.min(rest.length, 4); i++) {
    candidates.push({ ref: rest.slice(0, i).join('/'), subdir: rest.slice(i).join('/') });
  }
  let lastError: unknown;
  for (const cand of candidates) {
    const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/${cand.ref.split('/').map(encodeURIComponent).join('/')}`;
    try {
      const tarball = await http.bytes(url);
      const extracted = await extractTarball(tarball);
      return { ...extracted, ...cand };
    } catch (err) {
      lastError = err;
      if (!(err instanceof HttpError && err.status === 404)) break;
    }
  }
  if (lastError instanceof HttpError && lastError.status === 404) {
    throw new ScanError(`GitHub repository or ref not found (or private): ${owner}/${repo}${rest.length ? ` @ ${rest.join('/')}` : ''}`);
  }
  if (lastError instanceof ScanError) throw lastError;
  throw new ScanError(`Could not download ${owner}/${repo} from GitHub: ${(lastError as Error)?.message ?? 'unknown error'}`);
}

interface RepoResponse {
  full_name?: string;
  created_at?: string;
  pushed_at?: string;
  stargazers_count?: number;
  forks_count?: number;
  fork?: boolean;
  archived?: boolean;
  disabled?: boolean;
  license?: { spdx_id?: string; name?: string } | null;
  default_branch?: string;
  owner?: { login?: string; type?: string };
}

/** Best-effort metadata. Returns undefined (never throws) when the API is unreachable or rate limited. */
export async function fetchGitHubMeta(http: Http, owner: string, repo: string, opts: ScanOptions): Promise<{ meta?: GitHubMeta; note?: string }> {
  const headers: Record<string, string> = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
  if (opts.githubToken) headers.authorization = `Bearer ${opts.githubToken}`;
  const api = `https://api.github.com/repos/${owner}/${repo}`;
  try {
    const { data } = await http.json<RepoResponse>(api, headers);
    const meta: GitHubMeta = {
      fullName: data.full_name ?? `${owner}/${repo}`,
      createdAt: data.created_at,
      pushedAt: data.pushed_at,
      stars: data.stargazers_count,
      forks: data.forks_count,
      isFork: data.fork,
      archived: data.archived,
      disabled: data.disabled,
      license: data.license === undefined ? undefined : data.license ? (data.license.spdx_id && data.license.spdx_id !== 'NOASSERTION' ? data.license.spdx_id : data.license.name ?? 'other') : null,
      ownerType: data.owner?.type,
      defaultBranch: data.default_branch,
    };
    // Commit count: ask for one commit per page and read the last page number from the Link header.
    try {
      const commits = await http.json<unknown[]>(`${api}/commits?per_page=1`, headers);
      const last = /[?&]page=(\d+)>;\s*rel="last"/.exec(commits.headers.get('link') ?? '');
      meta.commitCount = last ? Number(last[1]) : Array.isArray(commits.data) ? commits.data.length : undefined;
    } catch {
      // optional signal
    }
    try {
      const login = data.owner?.login ?? owner;
      const user = await http.json<{ created_at?: string }>(`https://api.github.com/users/${login}`, headers);
      meta.ownerCreatedAt = user.data.created_at;
    } catch {
      // optional signal
    }
    return { meta };
  } catch (err) {
    const why = err instanceof HttpError ? `HTTP ${err.status}${err.status === 403 || err.status === 429 ? ' (rate limited? set GITHUB_TOKEN)' : ''}` : (err as Error).message;
    return { note: `GitHub metadata unavailable (${why}); trust signals skipped.` };
  }
}
