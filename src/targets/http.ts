/** Tiny fetch helpers with timeouts and size caps. */
import { ScanError } from '../errors.js';
import type { FetchLike, ScanOptions } from '../types.js';

export const USER_AGENT = 'mcp-firewall';
export const MAX_DOWNLOAD_BYTES = 60 * 1024 * 1024;

export class HttpError extends Error {
  constructor(public readonly status: number, public readonly url: string) {
    super(`HTTP ${status} for ${url}`);
  }
}

export interface Http {
  json<T>(url: string, headers?: Record<string, string>): Promise<{ data: T; headers: Headers }>;
  bytes(url: string, headers?: Record<string, string>): Promise<Buffer>;
}

export function createHttp(opts: ScanOptions): Http {
  const doFetch: FetchLike = opts.fetch ?? ((url, init) => fetch(url, init));
  const timeout = opts.timeoutMs ?? 20_000;

  async function request(url: string, headers: Record<string, string> = {}): Promise<Response> {
    if (opts.offline) throw new ScanError(`Offline mode: refusing to fetch ${url}`);
    if (!/^https:\/\//i.test(url)) throw new ScanError(`Refusing non-HTTPS download: ${url}`);
    const res = await doFetch(url, { headers: { 'user-agent': USER_AGENT, ...headers }, signal: AbortSignal.timeout(timeout) });
    if (!res.ok) throw new HttpError(res.status, url);
    return res;
  }

  return {
    async json<T>(url: string, headers?: Record<string, string>) {
      const res = await request(url, { accept: 'application/json', ...headers });
      return { data: (await res.json()) as T, headers: res.headers };
    },
    async bytes(url: string, headers?: Record<string, string>) {
      const res = await request(url, headers);
      const declared = Number(res.headers.get('content-length') ?? 0);
      if (declared > MAX_DOWNLOAD_BYTES) throw new ScanError(`Download too large (${declared} bytes): ${url}`);
      if (!res.body) return Buffer.from(await res.arrayBuffer());
      const chunks: Buffer[] = [];
      let total = 0;
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_DOWNLOAD_BYTES) {
          await reader.cancel();
          throw new ScanError(`Download exceeded ${MAX_DOWNLOAD_BYTES >> 20} MB: ${url}`);
        }
        chunks.push(Buffer.from(value));
      }
      return Buffer.concat(chunks);
    },
  };
}
