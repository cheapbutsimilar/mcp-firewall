/**
 * npm / PyPI targets. Reads registry metadata (install hooks, entry points,
 * maintainers, dates) and, when possible, downloads the published tarball for
 * the same static analysis a GitHub repo gets. Nothing is installed.
 */
import { ScanError } from '../errors.js';
import { makeFile } from '../files.js';
import type { RegistryMeta, ScanFile } from '../types.js';
import { extractTarball, type Extracted } from './archive.js';
import { HttpError, type Http } from './http.js';

export interface RegistryResult {
  meta: RegistryMeta;
  /** Files synthesised from metadata (used when the tarball could not be fetched). */
  files: ScanFile[];
  extracted?: Extracted;
  notes: string[];
}

interface NpmVersion {
  name?: string;
  version?: string;
  scripts?: Record<string, string>;
  bin?: string | Record<string, string>;
  main?: string;
  repository?: string | { url?: string };
  license?: unknown;
  deprecated?: string;
  dist?: { tarball?: string };
  maintainers?: Array<{ name?: string }>;
}

interface NpmDoc {
  name?: string;
  'dist-tags'?: Record<string, string>;
  versions?: Record<string, NpmVersion>;
  time?: Record<string, string>;
  maintainers?: Array<{ name?: string }>;
}

const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall', 'prepare'];
const ALLOWED_TARBALL_HOSTS = new Set(['registry.npmjs.org', 'files.pythonhosted.org']);

function allowedTarball(url: string | undefined): url is string {
  if (!url) return false;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' && ALLOWED_TARBALL_HOSTS.has(u.hostname);
  } catch {
    return false;
  }
}

async function tryExtract(http: Http, url: string | undefined, notes: string[]): Promise<Extracted | undefined> {
  if (!allowedTarball(url)) {
    notes.push('Package archive is not hosted on the official registry CDN; contents were NOT scanned (metadata only).');
    return undefined;
  }
  try {
    return await extractTarball(await http.bytes(url));
  } catch (err) {
    notes.push(`Could not download or unpack the package archive (${(err as Error).message}); contents were NOT scanned (metadata only).`);
    return undefined;
  }
}

export async function fetchNpm(http: Http, name: string, version?: string): Promise<RegistryResult> {
  const url = `https://registry.npmjs.org/${name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)}`;
  let doc: NpmDoc;
  try {
    doc = (await http.json<NpmDoc>(url)).data;
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) throw new HttpError(404, url);
    if (err instanceof ScanError) throw err;
    throw new ScanError(`npm registry lookup failed for "${name}": ${(err as Error).message}`);
  }
  const versions = doc.versions ?? {};
  const resolved = version ? (doc['dist-tags']?.[version] ?? version) : doc['dist-tags']?.latest ?? Object.keys(versions).pop();
  const manifest = resolved ? versions[resolved] : undefined;
  if (!resolved || !manifest) throw new ScanError(`npm package "${name}" has no version "${version ?? 'latest'}".`);

  const scripts = manifest.scripts ?? {};
  const installScripts: Record<string, string> = {};
  for (const key of INSTALL_SCRIPTS) if (typeof scripts[key] === 'string') installScripts[key] = scripts[key];
  const entryPoints: Record<string, string> = {};
  if (typeof manifest.bin === 'string') entryPoints[name] = manifest.bin;
  else if (manifest.bin) Object.assign(entryPoints, manifest.bin);
  if (manifest.main) entryPoints.main = manifest.main;
  const repo = typeof manifest.repository === 'string' ? manifest.repository : manifest.repository?.url;

  const meta: RegistryMeta = {
    registry: 'npm',
    name: doc.name ?? name,
    version: resolved,
    createdAt: doc.time?.created,
    latestPublishedAt: doc.time?.[resolved],
    versionCount: Object.keys(versions).length,
    maintainers: (doc.maintainers ?? manifest.maintainers ?? []).map((m) => m.name ?? '').filter(Boolean),
    repository: repo ?? null,
    license: typeof manifest.license === 'string' ? manifest.license : null,
    deprecated: manifest.deprecated ?? null,
    installScripts,
    entryPoints,
  };

  const notes: string[] = [];
  const extracted = await tryExtract(http, manifest.dist?.tarball, notes);
  meta.tarballScanned = Boolean(extracted);
  // Without the tarball we can still analyse the published manifest (hooks, dependencies).
  const files = extracted ? [] : [makeFile('package.json', JSON.stringify(manifest, null, 2))];
  return { meta, files, extracted, notes };
}

interface PypiFile {
  packagetype?: string;
  filename?: string;
  url?: string;
  upload_time_iso_8601?: string;
  yanked?: boolean;
}

interface PypiDoc {
  info?: {
    name?: string;
    version?: string;
    license?: string | null;
    home_page?: string | null;
    project_urls?: Record<string, string> | null;
    author?: string | null;
    author_email?: string | null;
    maintainer?: string | null;
    yanked?: boolean;
  };
  releases?: Record<string, PypiFile[]>;
  urls?: PypiFile[];
}

export async function fetchPypi(http: Http, name: string, version?: string): Promise<RegistryResult> {
  const base = `https://pypi.org/pypi/${encodeURIComponent(name)}`;
  const url = version ? `${base}/${encodeURIComponent(version)}/json` : `${base}/json`;
  let doc: PypiDoc;
  try {
    doc = (await http.json<PypiDoc>(url)).data;
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) throw new HttpError(404, url);
    if (err instanceof ScanError) throw err;
    throw new ScanError(`PyPI lookup failed for "${name}": ${(err as Error).message}`);
  }
  const info = doc.info ?? {};
  const files = doc.urls ?? [];
  const uploads = Object.values(doc.releases ?? {}).flat().map((f) => f.upload_time_iso_8601).filter((t): t is string => Boolean(t)).sort();
  const urls = Object.entries(info.project_urls ?? {});
  const repo = urls.find(([k, v]) => /source|repo|code|github|gitlab/i.test(k) || /github\.com|gitlab\.com|bitbucket\.org|codeberg\.org/i.test(v))?.[1]
    ?? (info.home_page && /github\.com|gitlab\.com|bitbucket\.org|codeberg\.org/i.test(info.home_page) ? info.home_page : null);
  const people = [info.author, info.maintainer, info.author_email].filter((p): p is string => Boolean(p && p.trim()));

  const meta: RegistryMeta = {
    registry: 'pypi',
    name: info.name ?? name,
    version: info.version ?? version,
    createdAt: uploads[0],
    latestPublishedAt: files.map((f) => f.upload_time_iso_8601).filter((t): t is string => Boolean(t)).sort()[0],
    versionCount: doc.releases ? Object.keys(doc.releases).length : undefined,
    // PyPI's JSON API often omits author fields, so an empty list is not a signal here.
    maintainers: people.length > 0 ? [people[0]!] : undefined,
    repository: repo,
    license: info.license ? info.license.slice(0, 80) : null,
    yanked: Boolean(info.yanked) || (files.length > 0 && files.every((f) => f.yanked)),
    installScripts: {},
    entryPoints: {},
  };

  const notes: string[] = [];
  const sdist = files.find((f) => f.packagetype === 'sdist' && /\.(tar\.gz|tgz)$/.test(f.filename ?? ''));
  let extracted: Extracted | undefined;
  if (sdist) {
    extracted = await tryExtract(http, sdist.url, notes);
  } else {
    notes.push('No .tar.gz source distribution is published (wheel-only); package contents were NOT scanned (metadata only).');
  }
  meta.tarballScanned = Boolean(extracted);
  return { meta, files: [], extracted, notes };
}
