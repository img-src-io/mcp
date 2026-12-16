import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { LookupAddress } from "node:dns";
import {
  BlockedUrlError,
  ResponseTooLargeError,
  createSafeLookup,
  isAllowedUrl,
  isBlockedAddress,
  safeGet,
} from "./safe-fetch.js";

// A real HTTP server on loopback stands in for an internal service. Only DNS is
// faked: the resolver maps test host names to the addresses a public DNS name
// like 127.0.0.1.nip.io would return.
let server: http.Server;
let port: number;
let hits: string[] = [];
let body = Buffer.from("PNGDATA");

beforeAll(async () => {
  server = http.createServer((req, res) => {
    hits.push(`${req.headers.host ?? ""}${req.url ?? ""}`);
    res.writeHead(200, { "content-type": "image/png" });
    res.end(body);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => { r(); }));
});

beforeEach(() => {
  hits = [];
  body = Buffer.from("PNGDATA");
});

function fakeResolver(records: Partial<Record<string, LookupAddress[]>>) {
  return (
    hostname: string,
    _options: unknown,
    callback: (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void
  ) => {
    const found = records[hostname];
    if (!found) {
      const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${hostname}`);
      err.code = "ENOTFOUND";
      callback(err, []);
      return;
    }
    callback(null, found);
  };
}

const v4 = (address: string): LookupAddress => ({ address, family: 4 });
const v6 = (address: string): LookupAddress => ({ address, family: 6 });
const opts = (lookup?: ReturnType<typeof createSafeLookup>) => ({
  signal: AbortSignal.timeout(5000),
  maxBytes: 1024,
  lookup,
});

describe("isBlockedAddress", () => {
  it.each([
    "127.0.0.1", "127.0.0.2", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",
    "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255",
    "::1", "::", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::7f00:1", "fe80::1",
    "fc00::1", "fd12:3456::1", "ff02::1", "2002:7f00:1::1", "2001::1", "2001:db8::1",
    "not-an-ip",
  ])("blocks %s", (address) => {
    expect(isBlockedAddress(address)).toBe(true);
  });

  it.each(["93.184.215.14", "8.8.8.8", "172.32.0.1", "2606:4700::6810:84e5", "2a00:1450::1"])(
    "allows %s",
    (address) => {
      expect(isBlockedAddress(address)).toBe(false);
    }
  );
});

describe("safeGet SSRF protection (DNS-aware)", () => {
  it("refuses a public name that resolves to loopback and sends no request", async () => {
    const lookup = createSafeLookup(fakeResolver({ "127.0.0.1.nip.io": [v4("127.0.0.1")] }));
    await expect(
      safeGet(`http://127.0.0.1.nip.io:${String(port)}/secret.png`, opts(lookup))
    ).rejects.toThrow(BlockedUrlError);
    expect(hits).toEqual([]);
  });

  it.each([
    ["metadata", [v4("169.254.169.254")]],
    ["rfc1918", [v4("10.0.0.5")]],
    ["mapped-ipv6", [v6("::ffff:127.0.0.1")]],
    ["one-bad-among-public", [v4("93.184.215.14"), v4("127.0.0.1")]],
    ["no-addresses", []],
  ])("refuses a name resolving to %s", async (_label, addresses) => {
    const lookup = createSafeLookup(fakeResolver({ "evil.test": addresses }));
    await expect(safeGet(`http://evil.test:${String(port)}/`, opts(lookup))).rejects.toThrow(
      BlockedUrlError
    );
    expect(hits).toEqual([]);
  });

  it("refuses a trailing-dot localhost, which the string check misses", async () => {
    const lookup = createSafeLookup(fakeResolver({ "localhost.": [v4("127.0.0.1"), v6("::1")] }));
    await expect(safeGet(`http://localhost.:${String(port)}/`, opts(lookup))).rejects.toThrow(
      BlockedUrlError
    );
    expect(hits).toEqual([]);
  });

  it("refuses an IP literal before any connection", async () => {
    await expect(safeGet(`http://127.0.0.2:${String(port)}/`, opts())).rejects.toThrow(
      BlockedUrlError
    );
    expect(hits).toEqual([]);
  });

  it("passes DNS errors through as ordinary errors", async () => {
    const lookup = createSafeLookup(fakeResolver({}));
    const err: unknown = await safeGet("http://missing.test/", opts(lookup)).catch(
      (e: unknown) => e
    );
    expect(err).toBeInstanceOf(Error);
    expect(err).not.toBeInstanceOf(BlockedUrlError);
    expect((err as NodeJS.ErrnoException).code).toBe("ENOTFOUND");
  });
});

describe("safeGet response handling", () => {
  // Pins the connection to the loopback server to test the response path; this
  // lookup is deliberately unsafe and exists only in the test.
  const pinned: ReturnType<typeof createSafeLookup> = (_host, options, callback) => {
    if (options.all) callback(null, [v4("127.0.0.1")]);
    else callback(null, "127.0.0.1", 4);
  };

  it("returns status, content type and body", async () => {
    const res = await safeGet(`http://img.test:${String(port)}/a.png`, opts(pinned));
    expect(res.status).toBe(200);
    expect(res.contentType).toBe("image/png");
    expect(res.body.toString()).toBe("PNGDATA");
    expect(hits).toEqual([`img.test:${String(port)}/a.png`]);
  });

  it("rejects a body over maxBytes", async () => {
    body = Buffer.alloc(4096);
    await expect(
      safeGet(`http://img.test:${String(port)}/big.png`, opts(pinned))
    ).rejects.toBeInstanceOf(ResponseTooLargeError);
  });
});

describe("isAllowedUrl (SSRF Protection)", () => {
  it("should allow valid external URLs", () => {
    expect(isAllowedUrl("https://example.com/image.jpg").allowed).toBe(true);
    expect(isAllowedUrl("http://cdn.example.org/photo.png").allowed).toBe(true);
    expect(isAllowedUrl("https://images.unsplash.com/photo-123").allowed).toBe(true);
  });

  it("should block localhost URLs", () => {
    expect(isAllowedUrl("http://localhost/secret").allowed).toBe(false);
    expect(isAllowedUrl("http://127.0.0.1/admin").allowed).toBe(false);
    expect(isAllowedUrl("http://0.0.0.0:8080/api").allowed).toBe(false);
    expect(isAllowedUrl("http://[::1]/internal").allowed).toBe(false);
  });

  it("should block cloud metadata endpoints", () => {
    expect(isAllowedUrl("http://169.254.169.254/latest/meta-data/").allowed).toBe(false);
    expect(isAllowedUrl("http://metadata.google.internal/computeMetadata/").allowed).toBe(false);
    expect(isAllowedUrl("http://metadata.goog/v1/").allowed).toBe(false);
  });

  it("should block private network IPs (RFC 1918)", () => {
    // 10.0.0.0/8
    expect(isAllowedUrl("http://10.0.0.1/internal").allowed).toBe(false);
    expect(isAllowedUrl("http://10.255.255.255/secret").allowed).toBe(false);

    // 172.16.0.0/12
    expect(isAllowedUrl("http://172.16.0.1/admin").allowed).toBe(false);
    expect(isAllowedUrl("http://172.31.255.255/config").allowed).toBe(false);
    expect(isAllowedUrl("http://172.15.0.1/image.jpg").allowed).toBe(true); // Not in range
    expect(isAllowedUrl("http://172.32.0.1/image.jpg").allowed).toBe(true); // Not in range

    // 192.168.0.0/16
    expect(isAllowedUrl("http://192.168.1.1/router").allowed).toBe(false);
    expect(isAllowedUrl("http://192.168.0.100/local").allowed).toBe(false);
  });

  it("should block link-local addresses", () => {
    expect(isAllowedUrl("http://169.254.1.1/link-local").allowed).toBe(false);
    expect(isAllowedUrl("http://169.254.100.200/apipa").allowed).toBe(false);
  });

  it("should block non-http protocols", () => {
    expect(isAllowedUrl("file:///etc/passwd").allowed).toBe(false);
    expect(isAllowedUrl("ftp://ftp.example.com/image.jpg").allowed).toBe(false);
    expect(isAllowedUrl("gopher://evil.com/").allowed).toBe(false);
  });

  it("should reject invalid URLs", () => {
    expect(isAllowedUrl("not-a-url").allowed).toBe(false);
    expect(isAllowedUrl("").allowed).toBe(false);
    expect(isAllowedUrl("://missing-protocol").allowed).toBe(false);
  });

  it("should block IPv6 addresses (SSRF via ::ffff: mapping)", () => {
    expect(isAllowedUrl("http://[::ffff:127.0.0.1]/secret").allowed).toBe(false);
    expect(isAllowedUrl("http://[::ffff:169.254.169.254]/metadata").allowed).toBe(false);
    expect(isAllowedUrl("http://[::ffff:10.0.0.1]/internal").allowed).toBe(false);
    expect(isAllowedUrl("http://[::ffff:192.168.1.1]/admin").allowed).toBe(false);
  });

  it("should block octal IP representations", () => {
    // 0177.0.0.1 = 127.0.0.1 in octal
    expect(isAllowedUrl("http://0177.0.0.1/").allowed).toBe(false);
    expect(isAllowedUrl("http://00.0.0.0/").allowed).toBe(false);
    expect(isAllowedUrl("http://012.0.0.1/").allowed).toBe(false);
  });

  it("should block hex IP representations", () => {
    // 0x7f.0.0.1 = 127.0.0.1 in hex
    expect(isAllowedUrl("http://0x7f.0.0.1/").allowed).toBe(false);
    expect(isAllowedUrl("http://0x7f000001/").allowed).toBe(false);
    expect(isAllowedUrl("http://0xA9FEA9FE/").allowed).toBe(false); // 169.254.169.254
  });

  it("should block single decimal IP representations", () => {
    // 2130706433 = 127.0.0.1 as single decimal
    expect(isAllowedUrl("http://2130706433/").allowed).toBe(false);
  });

  it("should block the rest of loopback and other reserved IPv4 ranges", () => {
    expect(isAllowedUrl("http://127.0.0.2/").allowed).toBe(false);
    expect(isAllowedUrl("http://127.255.255.254/").allowed).toBe(false);
    expect(isAllowedUrl("http://0.1.2.3/").allowed).toBe(false);
    expect(isAllowedUrl("http://100.64.0.1/").allowed).toBe(false);
    expect(isAllowedUrl("http://224.0.0.1/").allowed).toBe(false);
    expect(isAllowedUrl("http://255.255.255.255/").allowed).toBe(false);
  });

  it("should still allow valid domain names starting with numbers", () => {
    // Domains with numbers are fine as long as they have non-numeric parts
    expect(isAllowedUrl("https://123.example.com/image.jpg").allowed).toBe(true);
    expect(isAllowedUrl("https://1password.com/image.jpg").allowed).toBe(true);
  });

  it("should provide meaningful error reasons", () => {
    expect(isAllowedUrl("http://localhost/").reason).toBe("Localhost URLs are not allowed");
    expect(isAllowedUrl("http://10.0.0.1/").reason).toBe("Private network URLs are not allowed");
    expect(isAllowedUrl("http://169.254.169.254/").reason).toBe(
      "Cloud metadata endpoints are not allowed"
    );
    expect(isAllowedUrl("file:///etc/passwd").reason).toContain("Protocol");
  });
});
