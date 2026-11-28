/** Text helpers shared by rules and reporters. */

const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|[\u{E0000}-\u{E0FFF}]/gu;

/** Makes invisible / control characters visible as \u{XXXX} escapes. */
export function visualize(text: string): string {
  return text.replace(INVISIBLE, (ch) => `\\u{${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}}`);
}

/** Builds a safe, bounded, single-line snippet for reports. */
export function snippet(text: string, max = 180): string {
  const collapsed = text.replace(/\s+/g, ' ').trim();
  const clipped = collapsed.length > max ? `${collapsed.slice(0, max)}…` : collapsed;
  return visualize(clipped);
}

/** Snippet centred on a match index so long lines still show the relevant part. */
export function snippetAround(line: string, index: number, matchLength: number, max = 180): string {
  if (line.length <= max) return snippet(line, max);
  const start = Math.max(0, index - Math.floor((max - Math.min(matchLength, max)) / 2));
  const piece = line.slice(start, start + max);
  return `${start > 0 ? '…' : ''}${snippet(piece, max)}`;
}

/** 1-based line number of a character offset. */
export function lineOf(content: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

/** Share of printable characters in a string (0..1). */
export function printableRatio(text: string): number {
  if (text.length === 0) return 0;
  let ok = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || c > 160) ok++;
  }
  return ok / text.length;
}
