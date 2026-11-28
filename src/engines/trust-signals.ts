/**
 * Engine 6: trust signals.
 * Reputation metadata from GitHub / npm / PyPI. These never prove malice, so
 * every rule is capped at medium and the engine alone can only raise CAUTION.
 */
import type { Engine, GitHubMeta, Match, RegistryMeta, Rule, ScanContext, Severity } from '../types.js';

const category = 'trust-signals' as const;
const DAY = 24 * 60 * 60 * 1000;

function ageDays(iso: string | undefined, now: Date): number | undefined {
  if (!iso) return undefined;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? undefined : Math.max(0, (now.getTime() - t) / DAY);
}

/** Thresholds are data so they can be tuned and tested in one place. */
export const THRESHOLDS = {
  repoVeryNewDays: 14,
  repoNewDays: 90,
  lowStars: 5,
  fewCommits: 5,
  staleDays: 730,
  ownerNewDays: 30,
  packageVeryNewDays: 14,
  packageNewDays: 90,
  freshReleaseHours: 72,
  fewVersions: 2,
};

type GhCheck = (gh: GitHubMeta, now: Date) => Match | undefined;
type RegCheck = (reg: RegistryMeta, now: Date) => Match | undefined;

const gh = (fn: GhCheck) => (ctx: ScanContext): Match[] => {
  const m = ctx.github ? fn(ctx.github, ctx.now) : undefined;
  return m ? [m] : [];
};
const reg = (fn: RegCheck) => (ctx: ScanContext): Match[] => {
  const m = ctx.registry ? fn(ctx.registry, ctx.now) : undefined;
  return m ? [m] : [];
};
const days = (n: number): string => `${Math.floor(n)} day(s)`;

export const rules: Rule[] = [
  {
    id: 'TS-001', category, severity: 'medium',
    title: 'Very new repository',
    description: 'The GitHub repository was created recently (medium under 14 days, low under 90 days), so it has had little time to be vetted by anyone.',
    remediation: 'Look for an older, established alternative or review the full source yourself before installing.',
    checkProject: gh((g, now) => {
      const age = ageDays(g.createdAt, now);
      if (age === undefined || age >= THRESHOLDS.repoNewDays) return undefined;
      const severity: Severity = age < THRESHOLDS.repoVeryNewDays ? 'medium' : 'low';
      return { severity, snippet: `created_at: ${g.createdAt}`, detail: `Repository is ${days(age)} old.` };
    }),
  },
  {
    id: 'TS-002', category, severity: 'low',
    title: 'Few stars',
    description: 'The repository has fewer than 5 stars, i.e. almost no community adoption signal.',
    remediation: 'Do not rely on popularity here; verify the author and code directly.',
    checkProject: gh((g) => (g.stars !== undefined && g.stars < THRESHOLDS.lowStars
      ? { snippet: `stargazers_count: ${g.stars}`, detail: `Repository has ${g.stars} star(s).` } : undefined)),
  },
  {
    id: 'TS-003', category, severity: 'low',
    title: 'Very short commit history',
    description: 'The default branch has fewer than 5 commits, typical for throw-away or freshly staged repositories.',
    remediation: 'Check who authored the commits and whether the code was copied from another project.',
    checkProject: gh((g) => (g.commitCount !== undefined && g.commitCount < THRESHOLDS.fewCommits
      ? { snippet: `commits: ${g.commitCount}`, detail: `Repository has ${g.commitCount} commit(s).` } : undefined)),
  },
  {
    id: 'TS-004', category, severity: 'low',
    title: 'No license',
    description: 'GitHub detects no license for the repository, so usage rights are undefined and the project is less likely to be maintained seriously.',
    remediation: 'Ask the author to add a license, or confirm you are allowed to use the code.',
    checkProject: gh((g) => (g.license === null ? { snippet: 'license: none', detail: 'No license detected.' } : undefined)),
  },
  {
    id: 'TS-005', category, severity: 'medium',
    title: 'Archived or disabled repository',
    description: 'The repository is archived (read-only) or disabled, so security issues will not be fixed.',
    remediation: 'Prefer a maintained fork or alternative; if you must use it, pin a reviewed commit.',
    checkProject: gh((g) => (g.archived || g.disabled
      ? { snippet: `archived: ${Boolean(g.archived)}, disabled: ${Boolean(g.disabled)}`, detail: g.disabled ? 'Repository is disabled.' : 'Repository is archived.' } : undefined)),
  },
  {
    id: 'TS-006', category, severity: 'low',
    title: 'Fork of another repository',
    description: 'The repository is a fork. Malicious forks of popular projects are a common lure; changes relative to upstream are what matter.',
    remediation: 'Install from the upstream repository, or diff the fork against upstream before trusting it.',
    checkProject: gh((g) => (g.isFork ? { snippet: 'fork: true', detail: `Forks of this fork: ${g.forks ?? 0}.` } : undefined)),
  },
  {
    id: 'TS-007', category, severity: 'medium',
    title: 'Brand-new owner account',
    description: 'The GitHub account that owns the repository was created less than 30 days ago.',
    remediation: 'Treat as anonymous code: review everything, and check whether it impersonates a known project.',
    checkProject: gh((g, now) => {
      const age = ageDays(g.ownerCreatedAt, now);
      return age !== undefined && age < THRESHOLDS.ownerNewDays
        ? { snippet: `owner created_at: ${g.ownerCreatedAt}`, detail: `Owner account is ${days(age)} old.` } : undefined;
    }),
  },
  {
    id: 'TS-008', category, severity: 'low',
    title: 'Unmaintained repository',
    description: 'No push to the repository for more than two years.',
    remediation: 'Check open issues for unpatched vulnerabilities and prefer a maintained alternative.',
    checkProject: gh((g, now) => {
      const age = ageDays(g.pushedAt, now);
      return age !== undefined && age > THRESHOLDS.staleDays
        ? { snippet: `pushed_at: ${g.pushedAt}`, detail: `Last push was ${days(age)} ago.` } : undefined;
    }),
  },
  {
    id: 'TS-101', category, severity: 'medium',
    title: 'Very new package',
    description: 'The npm / PyPI package was first published recently (medium under 14 days, low under 90 days).',
    remediation: 'Wait, or verify the publisher and compare the package content with its claimed source repository.',
    checkProject: reg((r, now) => {
      const age = ageDays(r.createdAt, now);
      if (age === undefined || age >= THRESHOLDS.packageNewDays) return undefined;
      const severity: Severity = age < THRESHOLDS.packageVeryNewDays ? 'medium' : 'low';
      return { severity, snippet: `first published: ${r.createdAt}`, detail: `Package is ${days(age)} old.` };
    }),
  },
  {
    id: 'TS-102', category, severity: 'low',
    title: 'Freshly published release',
    description: 'The version being installed was published less than 72 hours ago; compromised releases are usually caught within the first days.',
    remediation: 'Pin the previous release or wait a few days before upgrading.',
    checkProject: reg((r, now) => {
      const age = ageDays(r.latestPublishedAt, now);
      const first = ageDays(r.createdAt, now);
      // A brand-new package is already covered by TS-101.
      if (age === undefined || age * 24 >= THRESHOLDS.freshReleaseHours || (first !== undefined && first < THRESHOLDS.packageNewDays)) return undefined;
      return { snippet: `${r.version ?? 'latest'} published: ${r.latestPublishedAt}`, detail: `Release is ${Math.floor(age * 24)} hour(s) old.` };
    }),
  },
  {
    id: 'TS-103', category, severity: 'low',
    title: 'Very few published versions',
    description: 'The package has at most two published versions, so there is no release history to judge it by.',
    remediation: 'Review the package contents manually; do not assume it is the established project its name suggests.',
    checkProject: reg((r) => (r.versionCount !== undefined && r.versionCount <= THRESHOLDS.fewVersions
      ? { snippet: `versions: ${r.versionCount}`, detail: `Only ${r.versionCount} version(s) published.` } : undefined)),
  },
  {
    id: 'TS-104', category, severity: 'low',
    title: 'No source repository linked',
    description: 'Registry metadata does not link to a source repository, so the published artifact cannot be compared with reviewable source.',
    remediation: 'Find the real source repository and confirm the package is published by its maintainers.',
    checkProject: reg((r) => (r.repository === null ? { snippet: 'repository: none', detail: 'No repository URL in registry metadata.' } : undefined)),
  },
  {
    id: 'TS-105', category, severity: 'medium',
    title: 'Deprecated or yanked package',
    description: 'The package version is marked deprecated (npm) or yanked (PyPI) by its maintainers or the registry.',
    remediation: 'Do not install it. Use the replacement named in the deprecation notice.',
    checkProject: reg((r) => (r.deprecated || r.yanked
      ? { snippet: r.deprecated ? `deprecated: ${String(r.deprecated).slice(0, 140)}` : 'yanked: true', detail: r.yanked ? 'Release was yanked.' : 'Release is deprecated.' } : undefined)),
  },
  {
    id: 'TS-106', category, severity: 'info',
    title: 'Maintainer information',
    description: 'Lists how many maintainers can publish the package (info; low when the registry reports none).',
    remediation: 'A single or unknown maintainer means one compromised account can ship malware; pin exact versions.',
    checkProject: reg((r) => {
      if (!r.maintainers) return undefined;
      if (r.maintainers.length === 0) return { severity: 'low', snippet: 'maintainers: none', detail: 'Registry lists no maintainers.' };
      if (r.maintainers.length === 1) return { snippet: `maintainers: ${r.maintainers[0]}`, detail: 'Single maintainer.' };
      return undefined;
    }),
  },
];

export const engine: Engine = {
  id: category,
  title: 'Trust signals',
  rules,
  skip: (ctx) => (ctx.github || ctx.registry ? undefined : 'no GitHub / registry metadata available (local or offline scan)'),
};
