import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { LookupAddress } from "node:dns";
import {
  BlockedUrlError,
  ResponseTooLargeError,
  createSafeLookup,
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
