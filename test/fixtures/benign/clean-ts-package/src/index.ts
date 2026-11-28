export interface SlugOptions {
  /** Separator placed between words. */
  separator?: string;
  /** Maximum length of the slug. */
  maxLength?: number;
}

const DIACRITICS = /[\u0300-\u036f]/g;

/** Turns "Héllo, Wörld!" into "hello-world". */
export function slugify(title: string, options: SlugOptions = {}): string {
  const separator = options.separator ?? '-';
  const words = title
    .normalize('NFKD')
    .replace(DIACRITICS, '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((word) => word.length > 0);
  const slug = words.join(separator);
  return options.maxLength ? slug.slice(0, options.maxLength) : slug;
}

/** Reads the slug length limit from the environment, falling back to 80. */
export function defaultMaxLength(): number {
  const raw = process.env.SLUG_MAX_LENGTH;
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 80;
}
