import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

/**
 * SSRF guard options. By default private/loopback/link-local targets are
 * blocked. Local agent testing can opt in explicitly:
 *
 * - `allowPrivateTargets: true` allows a private or loopback address only
 *   when it is the literal host written in the configured URL (e.g.
 *   `http://127.0.0.1:8080/agent`, `http://localhost:8080/agent`). It does
 *   NOT allow a public hostname that resolves to a private address — that
 *   is the DNS-rebinding shape and stays blocked.
 * - `allowedPrivateHosts: ["169.254.169.254"]` is an exact-host allowlist.
 *   It is the only way to reach a cloud metadata endpoint or an
 *   `.internal` / `.local` hostname, and it also covers a named host that
 *   resolves to a private address (the operator named that exact host).
 */
export interface UrlGuardOptions {
  allowPrivateTargets?: boolean | undefined;
  allowedPrivateHosts?: string[] | undefined;
}

export const PRIVATE_TARGETS_WARNING =
  "WARNING: allowPrivateTargets is enabled — secvix will contact " +
  "private/loopback targets. Use this only for local agent testing, " +
  "never against untrusted endpoints.";

/** Cloud metadata endpoints: blocked even with allowPrivateTargets. */
const METADATA_HOSTS = new Set([
  "169.254.169.254", // AWS / Azure / GCP IMDS
  "169.254.170.2", // AWS ECS task metadata
  "100.100.100.200", // Alibaba Cloud metadata
  "fd00:ec2::254", // AWS IMDS over IPv6
  "metadata.google.internal",
  "metadata.goog",
]);

function normalizeHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  if (h.endsWith(".")) h = h.slice(0, -1);
  return h;
}

function isPrivateIpv4(octets: number[]): boolean {
  if (octets.length !== 4) return true;
  const a = octets[0]!;
  const b = octets[1]!;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === "::1" || normalized === "::") return true;
  const mapped = normalized.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) {
    const octets = parseIpv4ToOctets(mapped[1]!);
    return octets ? isPrivateIpv4(octets) : true;
  }
  // URL parsing rewrites ::ffff:127.0.0.1 as ::ffff:7f00:1 — decode the
  // trailing 32 bits and apply the IPv4 rules to them.
  const mappedHex = normalized.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1]!, 16);
    const lo = Number.parseInt(mappedHex[2]!, 16);
    return isPrivateIpv4([hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]);
  }
  const first = Number.parseInt(normalized.split(":")[0] || "0", 16);
  if (Number.isNaN(first)) return true;
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

function parseIpv4ToOctets(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function isPrivateIp(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) {
    const octets = parseIpv4ToOctets(ip);
    return octets ? isPrivateIpv4(octets) : true;
  }
  if (kind === 6) return isPrivateIpv6(ip);
  return false;
}

export function sanitizeRequestHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (lower === "host" || lower === "content-length") continue;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(value)) {
      throw new Error("Invalid header: control characters not allowed");
    }
    out[key] = value;
  }
  return out;
}

export async function assertUrlAllowed(
  rawUrl: string,
  options: UrlGuardOptions = {},
): Promise<URL> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("Invalid target URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only http and https URLs are allowed");
  }

  const hostname = normalizeHost(url.hostname);
  const explicitlyAllowed = new Set(
    (options.allowedPrivateHosts ?? []).map(normalizeHost),
  );
  const hostExplicitlyAllowed = explicitlyAllowed.has(hostname);
  const allowPrivate = options.allowPrivateTargets === true;

  // Metadata endpoints need an exact allowlist entry; the broad
  // allowPrivateTargets opt-in is deliberately not enough.
  if (METADATA_HOSTS.has(hostname) && !hostExplicitlyAllowed) {
    throw new Error(
      "Request blocked: cloud metadata endpoint " +
        "(list it in allowedPrivateHosts to override)",
    );
  }

  const ipKind = isIP(hostname);
  if (ipKind) {
    if (isPrivateIp(hostname) && !allowPrivate && !hostExplicitlyAllowed) {
      throw new Error(
        `Request blocked: private or link-local IPv${ipKind} address ` +
          "(set allowPrivateTargets: true for local testing)",
      );
    }
    return url;
  }

  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    if (!allowPrivate && !hostExplicitlyAllowed) {
      throw new Error(
        "Request blocked: hostname is not allowed " +
          "(set allowPrivateTargets: true for local testing)",
      );
    }
    return url;
  }

  if (hostname.endsWith(".internal") || hostname.endsWith(".local")) {
    if (!hostExplicitlyAllowed) {
      throw new Error(
        "Request blocked: internal hostname suffix " +
          "(list the exact host in allowedPrivateHosts to override)",
      );
    }
    return url;
  }

  const records = await lookup(hostname, { all: true, verbatim: true });
  if (records.length === 0) {
    throw new Error("DNS lookup returned no addresses");
  }
  for (const rec of records) {
    if (
      METADATA_HOSTS.has(normalizeHost(rec.address)) &&
      !hostExplicitlyAllowed
    ) {
      throw new Error(
        "Request blocked: hostname resolves to a cloud metadata endpoint",
      );
    }
    if (isPrivateIp(rec.address) && !hostExplicitlyAllowed) {
      // DNS-rebinding guard: allowPrivateTargets covers only the literal /
      // configured host, never a name that resolves into private space.
      throw new Error(
        "Request blocked: hostname resolves to a private or link-local " +
          "address (DNS-rebinding guard; list the exact host in " +
          "allowedPrivateHosts if this is intentional)",
      );
    }
  }
  return url;
}

export interface SafeFetchOptions extends UrlGuardOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions = {},
): Promise<Response> {
  const url = await assertUrlAllowed(rawUrl, options);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = sanitizeRequestHeaders(options.headers);
    const requestInit: RequestInit = {
      method: options.method ?? "GET",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...headers,
      },
      signal: controller.signal,
      redirect: "manual",
    };
    if (options.body !== undefined) requestInit.body = options.body;
    const response = await fetch(url.toString(), requestInit);
    if (response.status >= 300 && response.status < 400) {
      throw new Error("HTTP redirects are not followed (SSRF hardening)");
    }
    return response;
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`Request timed out after ${timeoutMs}ms`);
    }
    if (err instanceof Error) throw new Error(err.message);
    throw new Error("Request failed");
  } finally {
    clearTimeout(timer);
  }
}

export async function readResponseTextLimited(
  response: Response,
): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error("Response body exceeds size limit");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
