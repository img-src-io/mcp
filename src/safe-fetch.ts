/**
 * SSRF-safe fetching for user-supplied URLs (upload_image with `url`).
 *
 * Checking the URL string is not enough: a public DNS name such as
 * 127.0.0.1.nip.io resolves to a loopback address. The check therefore runs
 * again on every address DNS returns, inside the socket's `lookup` hook, so
 * the connection goes only to an address that passed. Resolving first and
 * then calling fetch() would resolve the name twice and leave room for DNS
 * rebinding between the check and the connect.
 */

import { lookup as dnsLookup } from "node:dns";
import type { LookupAddress, LookupOptions } from "node:dns";
import http from "node:http";
import https from "node:https";
import { BlockList, isIP } from "node:net";
import type { LookupFunction } from "node:net";

/** A URL or a resolved address the guard refuses to connect to. */
export class BlockedUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BlockedUrlError";
  }
}

/** The response body is larger than the caller's limit. */
export class ResponseTooLargeError extends Error {
  constructor(readonly size: number) {
    super(`Response size ${String(size)} exceeds the limit`);
    this.name = "ResponseTooLargeError";
  }
}

// IPv4 ranges that are not publicly routable (IANA special-purpose registry).
const blockedIPv4 = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // RFC 1918
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata
  ["172.16.0.0", 12], // RFC 1918
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // documentation
  ["192.168.0.0", 16], // RFC 1918
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved, broadcast
] as const) {
  blockedIPv4.addSubnet(network, prefix, "ipv4");
}

// IPv6 is allowed only inside global unicast (2000::/3). That excludes
// loopback, unspecified, ULA, link-local, multicast, IPv4-mapped (::ffff:0:0/96)
// and NAT64 (64:ff9b::/96). Inside 2000::/3, Teredo and 6to4 embed an IPv4
// address and documentation space is unroutable.
const globalIPv6 = new BlockList();
globalIPv6.addSubnet("2000::", 3, "ipv6");
const blockedGlobalIPv6 = new BlockList();
blockedGlobalIPv6.addSubnet("2001::", 32, "ipv6"); // Teredo
blockedGlobalIPv6.addSubnet("2001:db8::", 32, "ipv6"); // documentation
blockedGlobalIPv6.addSubnet("2002::", 16, "ipv6"); // 6to4

/** True unless `address` is an IP literal in public, routable space. */
export function isBlockedAddress(address: string): boolean {
  try {
    switch (isIP(address)) {
      case 4:
        return blockedIPv4.check(address, "ipv4");
      case 6:
        return (
          !globalIPv6.check(address, "ipv6") || blockedGlobalIPv6.check(address, "ipv6")
        );
      default:
        return true;
    }
  } catch {
    // BlockList throws on forms it cannot parse (e.g. a zone id); never treat those as safe.
    return true;
  }
}

/**
 * Check a URL string before any network activity. This catches IP literals,
 * which never reach the DNS lookup hook, and gives clear error messages.
 */
export function isAllowedUrl(urlString: string): { allowed: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    return { allowed: false, reason: "Invalid URL format" };
  }

  // Only allow http and https protocols
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Protocol '${parsed.protocol}' is not allowed` };
  }

  const hostname = parsed.hostname.toLowerCase();

  // Block localhost variants
  const localhostPatterns = ["localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"];
  if (localhostPatterns.includes(hostname)) {
    return { allowed: false, reason: "Localhost URLs are not allowed" };
  }

  // Block cloud metadata endpoints
  const metadataEndpoints = [
    "169.254.169.254", // AWS, GCP, Azure metadata
    "metadata.google.internal",
    "metadata.goog",
  ];
  if (metadataEndpoints.includes(hostname)) {
    return { allowed: false, reason: "Cloud metadata endpoints are not allowed" };
  }

  // Block IPv6 literals (could map to internal IPs via ::ffff: prefix)
  // e.g., [::ffff:127.0.0.1], [::ffff:169.254.169.254]
  if (hostname.includes(":")) {
    return { allowed: false, reason: "IPv6 addresses are not allowed" };
  }

  // Block non-standard IP representations that could bypass IPv4 checks
  // Octal: 0177.0.0.1 (leading zeros), Hex: 0x7f.0.0.1, Single decimal: 2130706433
  if (/^0\d+\./.test(hostname) || /^0x[0-9a-f]/i.test(hostname) || /^\d+$/.test(hostname)) {
    return { allowed: false, reason: "Numeric IP representations are not allowed" };
  }

  if (isIP(hostname) === 4 && isBlockedAddress(hostname)) {
    return { allowed: false, reason: "Private network URLs are not allowed" };
  }

  return { allowed: true };
}

type Resolver = (
  hostname: string,
  options: LookupOptions & { all: true },
  callback: (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void
) => void;

/**
 * A socket `lookup` that resolves every address for the host and fails the
 * connection if any of them is blocked.
 */
export function createSafeLookup(resolver: Resolver = dnsLookup): LookupFunction {
  return (hostname, options, callback) => {
    resolver(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) {
        callback(err, "", 0);
        return;
      }
      const blocked = addresses.find((a) => isBlockedAddress(a.address));
      if (blocked || addresses.length === 0) {
        callback(
          new BlockedUrlError(
            blocked
              ? `Host '${hostname}' resolves to a private or reserved address (${blocked.address})`
              : `Host '${hostname}' did not resolve to any address`
          ),
          "",
          0
        );
        return;
      }
      if (options.all) {
        callback(null, addresses);
      } else {
        const [first] = addresses;
        callback(null, first.address, first.family);
      }
    });
  };
}

export interface SafeResponse {
  status: number;
  statusText: string;
  location: string | undefined;
  contentType: string | undefined;
  /** Empty unless the status is 2xx. */
  body: Buffer;
}

/**
 * GET a user-supplied URL without following redirects. Throws BlockedUrlError
 * when the URL or any address its host resolves to is not public, and
 * ResponseTooLargeError when the body would exceed `maxBytes`.
 */
export function safeGet(
  url: string,
  options: { signal: AbortSignal; maxBytes: number; lookup?: LookupFunction }
): Promise<SafeResponse> {
  const check = isAllowedUrl(url);
  if (!check.allowed) {
    return Promise.reject(new BlockedUrlError(check.reason ?? "URL not allowed"));
  }

  const client = new URL(url).protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.get(
      url,
      { signal: options.signal, lookup: options.lookup ?? createSafeLookup(), agent: false },
      (res) => {
        const status = res.statusCode ?? 0;
        const head = {
          status,
          statusText: res.statusMessage ?? "",
          location: res.headers.location,
          contentType: res.headers["content-type"],
        };
        if (status < 200 || status >= 300) {
          res.resume();
          resolve({ ...head, body: Buffer.alloc(0) });
          return;
        }

        const declared = Number(res.headers["content-length"]);
        if (Number.isFinite(declared) && declared > options.maxBytes) {
          req.destroy();
          reject(new ResponseTooLargeError(declared));
          return;
        }

        const chunks: Buffer[] = [];
        let received = 0;
        res.on("data", (chunk: Buffer) => {
          received += chunk.length;
          if (received > options.maxBytes) {
            req.destroy();
            reject(new ResponseTooLargeError(received));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({ ...head, body: Buffer.concat(chunks) });
        });
        res.on("error", reject);
      }
    );
    req.on("error", reject);
  });
}
