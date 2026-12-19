// Runs the real server (createServer) in-process over an in-memory MCP
// transport, against a fake img-src API on loopback. Only the far side of the
// HTTP connection is fake: each test checks the request the tool actually sent
// and the result the client got back. Image downloads for upload_image `url`
// go to the same loopback server through a pinned DNS lookup.
import { describe, it, expect, beforeAll, afterAll, afterEach } from "vitest";
import {
  createServer as createHttpServer,
  type IncomingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo, LookupFunction } from "node:net";
import { mkdirSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer, sanitizePath, type ServerOptions } from "./server.js";

const API_KEY = "imgsrc_test_key";
const ID = "abcdef1234567890";
const MB = 1024 * 1024;

interface Recorded {
  method: string;
  /** req.url as sent, before any normalization. */
  rawPath: string;
  url: URL;
  host: string;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

type Responder = (rec: Recorded, res: ServerResponse) => void;

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

let api: Server;
let port: number;
let apiUrl: string;
let requests: Recorded[] = [];
let respond: Responder;
const dir = mkdtempSync(join(tmpdir(), "mcp-server-test-"));

// Routes the server's image downloads to the loopback server. Deliberately
// unsafe; the real lookup refuses loopback (see safe-fetch.test.ts).
const pinnedLookup: LookupFunction = (_host, options, callback) => {
  if (options.all) callback(null, [{ address: "127.0.0.1", family: 4 }]);
  else callback(null, "127.0.0.1", 4);
};

const imageUrl = (path: string) => `http://img.test:${String(port)}${path}`;
const apiRequests = () => requests.filter((r) => r.host !== "img.test");
const imageRequests = () => requests.filter((r) => r.host === "img.test");

beforeAll(async () => {
  api = createHttpServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rec: Recorded = {
        method: req.method ?? "",
        rawPath: req.url ?? "",
        url: new URL(req.url ?? "/", "http://127.0.0.1"),
        host: (req.headers.host ?? "").split(":")[0],
        headers: req.headers,
        body: Buffer.concat(chunks),
      };
      requests.push(rec);
      respond(rec, res);
    });
  });
  await new Promise<void>((ok) => api.listen(0, "127.0.0.1", ok));
  port = (api.address() as AddressInfo).port;
  apiUrl = `http://127.0.0.1:${String(port)}`;
});

afterAll(async () => {
  api.closeAllConnections();
  await new Promise((ok) => api.close(ok));
  rmSync(dir, { recursive: true, force: true });
});

let client: Client | undefined;

async function connect(options: Partial<ServerOptions> = {}): Promise<Client> {
  requests = [];
  respond = (_rec, res) => {
    json(res, 404, { error: { code: "NOT_FOUND", message: "not found", status: 404 } });
  };
  const server = createServer({ apiUrl, apiKey: API_KEY, imageLookup: pinnedLookup, ...options });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  client = new Client({ name: "server-test", version: "0.0.0" });
  await client.connect(clientSide);
  return client;
}

afterEach(async () => {
  await client?.close();
  client = undefined;
  api.closeAllConnections();
});

interface ToolResult {
  isError: boolean;
  text: string;
  hasIsErrorKey: boolean;
}

async function callRaw(name: string, args: Record<string, unknown> = {}): Promise<ToolResult> {
  if (!client) throw new Error("connect() first");
  const result = await client.callTool({ name, arguments: args });
  const content = result.content as { type: string; text: string }[];
  return { isError: result.isError === true, text: content[0].text, hasIsErrorKey: "isError" in result };
}

async function call(name: string, args: Record<string, unknown> = {}) {
  const raw = await callRaw(name, args);
  return { ...raw, body: JSON.parse(raw.text) as Record<string, unknown> & { error?: Record<string, unknown> } };
}

async function form(rec: Recorded): Promise<FormData> {
  return new Request("http://local/", {
    method: "POST",
    headers: { "content-type": rec.headers["content-type"] ?? "" },
    body: rec.body,
  }).formData();
}

async function uploadedFile(rec: Recorded): Promise<File> {
  const file = (await form(rec)).get("file");
  if (!(file instanceof File)) throw new Error("no file part in the upload");
  return file;
}

function writeImage(name: string, bytes: number[] = [0x89, 0x50, 0x4e, 0x47]): string {
  const path = join(dir, name);
  writeFileSync(path, Buffer.from(bytes));
  return path;
}

const uploadOk: Responder = (rec, res) => {
  if (rec.method === "POST" && rec.url.pathname === "/api/v1/images") {
    json(res, 201, { id: ID, is_new: true, paths: ["photo.png"] });
  } else {
    json(res, 404, { error: { code: "NOT_FOUND", message: "not found", status: 404 } });
  }
};

// =============================================================================

describe("tool list", () => {
  it("registers the eight tools, and search_images takes no offset", async () => {
    const c = await connect();
    const { tools } = await c.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      "delete_image",
      "get_cdn_url",
      "get_image",
      "get_settings",
      "get_usage",
      "list_images",
      "search_images",
      "upload_image",
    ]);
    const search = tools.find((t) => t.name === "search_images");
    expect(Object.keys(search?.inputSchema.properties ?? {}).sort()).toEqual(["limit", "query"]);
  });

  it("does not describe image IDs as a hash prefix", async () => {
    const c = await connect();
    const { tools } = await c.listTools();
    expect(JSON.stringify(tools)).not.toContain("hash prefix");
  });
});

describe("API client (shared by every API tool)", () => {
  it("sends the API key as a bearer token", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { settings: { username: "alice" } });
    };
    await call("get_settings");
    expect(apiRequests()[0].headers.authorization).toBe(`Bearer ${API_KEY}`);
  });

  it("returns MISSING_API_KEY without a key and sends nothing", async () => {
    await connect({ apiKey: undefined });
    const r = await call("get_usage");
    expect(r.isError).toBe(true);
    expect(r.body.error).toMatchObject({ code: "MISSING_API_KEY", status: 401 });
    expect(requests).toEqual([]);
  });

  it("maps an API error body to code, message and status", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 404, { error: { code: "NOT_FOUND", message: "Image not found", status: 404 } });
    };
    const r = await call("get_image", { id: ID });
    expect(r.isError).toBe(true);
    expect(r.body.error).toEqual({ code: "NOT_FOUND", message: "Image not found", status: 404 });
  });

  it("keeps retry_after on a 429", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 429, {
        error: { code: "RATE_LIMIT_EXCEEDED", message: "Too many requests.", status: 429, retry_after: 1704067260 },
      });
    };
    const r = await call("list_images");
    expect(r.body.error).toEqual({
      code: "RATE_LIMIT_EXCEEDED",
      message: "Too many requests.",
      status: 429,
      retry_after: 1704067260,
    });
    // No retry: one request, one error back to the model.
    expect(apiRequests()).toHaveLength(1);
  });

  it("keeps validation details on a 400", async () => {
    await connect();
    const details = [{ path: "limit", message: "Too big", code: "too_big" }];
    respond = (_rec, res) => {
      json(res, 400, { error: { code: "VALIDATION_ERROR", message: "Request validation failed", status: 400, details } });
    };
    const r = await call("search_images", { query: "x" });
    expect(r.body.error).toMatchObject({ code: "VALIDATION_ERROR", details });
  });

  it("falls back to API_ERROR when the error body has no error object", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 500, { oops: true });
    };
    const r = await call("get_settings");
    expect(r.body.error).toEqual({ code: "API_ERROR", message: "API request failed with status 500", status: 500 });
  });

  it("uses the HTTP status even when the body claims another", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 503, { error: { code: "UNAVAILABLE", message: "down", status: 200 } });
    };
    const r = await call("get_settings");
    expect(r.body.error).toMatchObject({ code: "UNAVAILABLE", status: 503 });
  });

  it("returns JSON_PARSE_ERROR with the status for a non-JSON body", async () => {
    await connect();
    respond = (_rec, res) => {
      res.writeHead(502, { "content-type": "text/html" });
      res.end("<html>Bad gateway</html>");
    };
    const r = await call("get_usage");
    expect(r.body.error).toMatchObject({ code: "JSON_PARSE_ERROR", status: 502 });
    expect(r.body.error?.message).toMatch(/^Failed to parse API response: /);
  });

  it("returns NETWORK_ERROR when the API is unreachable", async () => {
    const closed = createHttpServer();
    await new Promise<void>((ok) => closed.listen(0, "127.0.0.1", ok));
    const closedPort = (closed.address() as AddressInfo).port;
    await new Promise((ok) => closed.close(ok));

    await connect({ apiUrl: `http://127.0.0.1:${String(closedPort)}` });
    const r = await call("get_settings");
    expect(r.body.error).toMatchObject({ code: "NETWORK_ERROR", status: 0 });
    expect(r.body.error?.message).toMatch(/^Failed to connect to img-src.io API: /);
  });

  it("returns TIMEOUT when the API does not answer in time", async () => {
    await connect({ timeoutMs: 50 });
    respond = () => {
      // never answer
    };
    const r = await call("get_settings");
    expect(r.body.error).toEqual({ code: "TIMEOUT", message: "Request timed out after 0.05 seconds", status: 0 });
  });

  it("returns success without an isError key", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { settings: { username: "alice" } });
    };
    const r = await call("get_settings");
    expect(r.hasIsErrorKey).toBe(false);
    expect(r.body).toEqual({ success: true, settings: { username: "alice" } });
  });
});

describe("upload_image", () => {
  it("file_path: posts the file with its name and MIME type", async () => {
    await connect();
    respond = uploadOk;
    const path = writeImage("photo.png", [1, 2, 3, 4]);
    const r = await call("upload_image", { file_path: path });

    expect(r.body).toEqual({
      success: true,
      image: { id: ID, is_new: true, paths: ["photo.png"] },
      message: "Image uploaded successfully",
    });
    const [rec] = apiRequests();
    expect(rec.method).toBe("POST");
    expect(rec.url.pathname).toBe("/api/v1/images");
    expect(rec.headers["content-type"]).toMatch(/^multipart\/form-data; boundary=/);
    const file = await uploadedFile(rec);
    expect(file.name).toBe("photo.png");
    expect(file.type).toBe("image/png");
    expect([...new Uint8Array(await file.arrayBuffer())]).toEqual([1, 2, 3, 4]);
    expect((await form(rec)).has("target_path")).toBe(false);
  });

  it("file_path: reports deduplication when the API says is_new false", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { id: ID, is_new: false });
    };
    const r = await call("upload_image", { file_path: writeImage("dup.jpg") });
    expect(r.body.message).toBe("Image uploaded (deduplicated - identical content already existed)");
  });

  it.each([
    ["photos/2024", "photos/2024"],
    ["/photos/2024/", "photos/2024"],
    ["../../etc", "etc"],
    ["a/../b", "a/b"],
    ["%2e%2e%2fsecret", "secret"],
    ["a\\b//c/./d", "a/b/c/d"],
  ])("sends target_path %j as the folder %j", async (target, sent) => {
    await connect();
    respond = uploadOk;
    await call("upload_image", { file_path: writeImage("t.png"), target_path: target });
    expect((await form(apiRequests()[0])).get("target_path")).toBe(sent);
  });

  it("omits target_path when it sanitizes to nothing", async () => {
    await connect();
    respond = uploadOk;
    await call("upload_image", { file_path: writeImage("t.png"), target_path: "../.." });
    expect((await form(apiRequests()[0])).has("target_path")).toBe(false);
  });

  it("data: decodes base64 and names the file from the MIME type", async () => {
    await connect();
    respond = uploadOk;
    const r = await call("upload_image", {
      data: Buffer.from([0xff, 0xd8, 0xff]).toString("base64"),
      mimeType: "image/jpeg",
    });
    expect(r.body.success).toBe(true);
    const file = await uploadedFile(apiRequests()[0]);
    expect(file.name).toBe("image.jpeg");
    expect(file.type).toBe("image/jpeg");
    expect([...new Uint8Array(await file.arrayBuffer())]).toEqual([0xff, 0xd8, 0xff]);
  });

  // The API names the stored file after this name, and falls back to its
  // extension when the bytes carry no signature (TGA), so it must be a real one.
  it.each([
    ["image/svg+xml", "image.svg"],
    ["image/x-icon", "image.ico"],
    ["image/vnd.microsoft.icon", "image.ico"],
    ["image/x-tga", "image.tga"],
    ["image/x-portable-anymap", "image.pnm"],
    ["image/vnd.radiance", "image.hdr"],
    ["image/x-exr", "image.exr"],
    ["image/png", "image.png"],
    ["image/jpg", "image.jpg"],
    ["image/qoi", "image.qoi"],
    ["IMAGE/PNG; charset=binary", "image.png"],
    ["application/octet-stream", "image.bin"],
  ])("data with mimeType %j: file name %j", async (mimeType, name) => {
    await connect();
    respond = uploadOk;
    await call("upload_image", { data: Buffer.from([1, 2, 3]).toString("base64"), mimeType });
    expect((await uploadedFile(apiRequests()[0])).name).toBe(name);
  });

  // Node's base64 decoder skips characters it does not know and never throws,
  // so without a check these would upload a few bytes of garbage.
  it.each([
    ["not base64 at all!"],
    ["data:image/png;base64,AQID"],
    ["AQID$$$$"],
    ["AQ=D"],
    ["AQIDB"],
  ])("data %j that is not base64: INVALID_BASE64, nothing sent", async (data) => {
    await connect();
    respond = uploadOk;
    const r = await call("upload_image", { data, mimeType: "image/png" });
    expect(r.isError).toBe(true);
    expect(r.body.error?.code).toBe("INVALID_BASE64");
    expect(requests).toEqual([]);
  });

  it.each([
    ["AQID", [1, 2, 3]],
    ["AQI", [1, 2]],
    ["AQI=", [1, 2]],
    ["AQ\nID\n", [1, 2, 3]],
    ["-_-_", [0xfb, 0xff, 0xbf]],
  ])("data %j decodes to %j", async (data, bytes) => {
    await connect();
    respond = uploadOk;
    const r = await call("upload_image", { data, mimeType: "image/png" });
    expect(r.body.success).toBe(true);
    expect([...new Uint8Array(await (await uploadedFile(apiRequests()[0])).arrayBuffer())]).toEqual(bytes);
  });

  it.each([
    ["notes.txt", "INVALID_FILE_TYPE", "Extension '.txt' is not a supported image format"],
    ["README", "INVALID_FILE_TYPE", "File has no extension"],
    ["missing.png", "FILE_NOT_FOUND", undefined],
  ])("file_path %s: %s, nothing sent", async (name, code, message) => {
    await connect();
    const r = await call("upload_image", { file_path: join(dir, name) });
    expect(r.isError).toBe(true);
    expect(r.body.error?.code).toBe(code);
    if (message) expect(r.body.error?.message).toBe(message);
    expect(requests).toEqual([]);
  });

  it("file_path to a directory: NOT_A_FILE", async () => {
    await connect();
    const sub = join(dir, "folder.png");
    mkdirSync(sub, { recursive: true });
    const r = await call("upload_image", { file_path: sub });
    expect(r.body.error?.code).toBe("NOT_A_FILE");
    expect(requests).toEqual([]);
  });

  it("file_path over 5 MB: IMAGE_TOO_LARGE before reading it", async () => {
    await connect();
    const path = join(dir, "huge.png");
    writeFileSync(path, "");
    truncateSync(path, 5 * MB + 1);
    const r = await call("upload_image", { file_path: path });
    expect(r.body.error).toEqual({ code: "IMAGE_TOO_LARGE", message: "Image size (5.00 MB) exceeds 5 MB limit" });
    expect(requests).toEqual([]);
  });

  it("data over 5 MB: IMAGE_TOO_LARGE, nothing sent", async () => {
    await connect();
    const r = await call("upload_image", {
      data: Buffer.alloc(5 * MB + 1).toString("base64"),
      mimeType: "image/png",
    });
    expect(r.body.error?.code).toBe("IMAGE_TOO_LARGE");
    expect(requests).toEqual([]);
  });

  it("passes a 409 through with the existing image", async () => {
    await connect();
    const existing = { id: ID, paths: ["photo.png"], is_new: false };
    respond = (_rec, res) => {
      json(res, 409, {
        error: { code: "DUPLICATE_IMAGE", message: "Image with same content already exists", status: 409 },
        existing_image: existing,
      });
    };
    const r = await call("upload_image", { file_path: writeImage("photo.png") });
    expect(r.isError).toBe(true);
    expect(r.body.error).toEqual({
      code: "DUPLICATE_IMAGE",
      message: "Image with same content already exists",
      status: 409,
      existing_image: existing,
    });
  });

  it.each([
    [{}, "One of file_path, url, or data is required"],
    [{ data: "AAAA" }, "mimeType is required when using data"],
    [{ url: "not a url" }, "Invalid URL format"],
  ])("rejects %j before calling the API", async (args, message) => {
    await connect();
    const r = await callRaw("upload_image", args);
    expect(r.isError).toBe(true);
    expect(r.text).toContain(message);
    expect(requests).toEqual([]);
  });

  describe("url", () => {
    it("downloads the image and uploads it under the URL's file name", async () => {
      await connect();
      respond = (rec, res) => {
        if (rec.host === "img.test") {
          res.writeHead(200, { "content-type": "image/webp" });
          res.end(Buffer.from([7, 7, 7]));
        } else uploadOk(rec, res);
      };
      const r = await call("upload_image", { url: imageUrl("/pics/cat.webp?size=large"), target_path: "pets" });

      expect(r.body.success).toBe(true);
      expect(imageRequests().map((q) => q.rawPath)).toEqual(["/pics/cat.webp?size=large"]);
      const [upload] = apiRequests();
      const file = await uploadedFile(upload);
      expect(file.name).toBe("cat.webp");
      expect(file.type).toBe("image/webp");
      expect([...new Uint8Array(await file.arrayBuffer())]).toEqual([7, 7, 7]);
      expect((await form(upload)).get("target_path")).toBe("pets");
    });

    it("follows one redirect and keeps the original file name", async () => {
      await connect();
      respond = (rec, res) => {
        if (rec.host !== "img.test") {
          uploadOk(rec, res);
        } else if (rec.url.pathname === "/short") {
          res.writeHead(302, { location: "/real/final.png" });
          res.end();
        } else {
          res.writeHead(200, { "content-type": "image/png" });
          res.end(Buffer.from([1]));
        }
      };
      const r = await call("upload_image", { url: imageUrl("/short") });
      expect(r.body.success).toBe(true);
      expect(imageRequests().map((q) => q.rawPath)).toEqual(["/short", "/real/final.png"]);
      expect((await uploadedFile(apiRequests()[0])).name).toBe("short");
    });

    it("stops at a second redirect: TOO_MANY_REDIRECTS", async () => {
      await connect();
      respond = (_rec, res) => {
        res.writeHead(302, { location: "/again" });
        res.end();
      };
      const r = await call("upload_image", { url: imageUrl("/loop") });
      expect(r.body.error?.code).toBe("TOO_MANY_REDIRECTS");
      expect(imageRequests()).toHaveLength(2);
      expect(apiRequests()).toEqual([]);
    });

    it("a redirect without Location: INVALID_REDIRECT", async () => {
      await connect();
      respond = (_rec, res) => {
        res.writeHead(301);
        res.end();
      };
      const r = await call("upload_image", { url: imageUrl("/a.png") });
      expect(r.body.error?.code).toBe("INVALID_REDIRECT");
      expect(apiRequests()).toEqual([]);
    });

    it("a non-2xx answer: FETCH_FAILED with the status", async () => {
      await connect();
      respond = (_rec, res) => {
        res.writeHead(404, "Not Found");
        res.end();
      };
      const r = await call("upload_image", { url: imageUrl("/gone.png") });
      expect(r.body.error).toEqual({ code: "FETCH_FAILED", message: "Failed to fetch image from URL: 404 Not Found" });
      expect(apiRequests()).toEqual([]);
    });

    it("refuses a loopback URL: FORBIDDEN_URL, nothing fetched", async () => {
      await connect();
      const r = await call("upload_image", { url: `http://127.0.0.1:${String(port)}/a.png` });
      expect(r.body.error).toEqual({ code: "FORBIDDEN_URL", message: "URL not allowed: Localhost URLs are not allowed" });
      expect(requests).toEqual([]);
    });

    it("refuses a redirect to a private address: FORBIDDEN_REDIRECT", async () => {
      await connect();
      respond = (_rec, res) => {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
        res.end();
      };
      const r = await call("upload_image", { url: imageUrl("/a.png") });
      expect(r.body.error?.code).toBe("FORBIDDEN_REDIRECT");
      expect(imageRequests()).toHaveLength(1);
      expect(apiRequests()).toEqual([]);
    });

    it("refuses a body declared over 5 MB: IMAGE_TOO_LARGE", async () => {
      await connect();
      respond = (_rec, res) => {
        res.writeHead(200, { "content-type": "image/png", "content-length": String(6 * MB) });
        res.flushHeaders();
      };
      const r = await call("upload_image", { url: imageUrl("/big.png") });
      expect(r.body.error).toEqual({ code: "IMAGE_TOO_LARGE", message: "Image size (6.00 MB) exceeds 5 MB limit" });
      expect(apiRequests()).toEqual([]);
    });

    it("gives up on a slow image host: TIMEOUT", async () => {
      await connect({ timeoutMs: 50 });
      respond = () => {
        // never answer
      };
      const r = await call("upload_image", { url: imageUrl("/slow.png") });
      expect(r.body.error).toEqual({ code: "TIMEOUT", message: "Image fetch timed out after 0.05 seconds" });
      expect(apiRequests()).toEqual([]);
    });

    it("a DNS failure: FETCH_ERROR", async () => {
      const failing: LookupFunction = (host, _options, callback) => {
        const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${host}`);
        err.code = "ENOTFOUND";
        callback(err, "", 0);
      };
      await connect({ imageLookup: failing });
      const r = await call("upload_image", { url: "http://missing.test/a.png" });
      expect(r.body.error).toEqual({
        code: "FETCH_ERROR",
        message: "Failed to fetch image from URL: getaddrinfo ENOTFOUND missing.test",
      });
      expect(requests).toEqual([]);
    });
  });
});

describe("list_images", () => {
  const page = { images: [], folders: [{ name: "2024", image_count: 3 }], total: 3, limit: 50, offset: 0, has_more: false };

  it("with no arguments sends no query", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, page);
    };
    const r = await call("list_images");
    expect(apiRequests()[0].method).toBe("GET");
    expect(apiRequests()[0].rawPath).toBe("/api/v1/images");
    expect(r.body).toEqual({ success: true, ...page });
  });

  it("sends folder as `path`, plus limit and offset, URL-encoded", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, page);
    };
    await call("list_images", { folder: "a b&c=d/2024", limit: 10, offset: 20 });
    const { searchParams } = apiRequests()[0].url;
    expect([...searchParams.keys()].sort()).toEqual(["limit", "offset", "path"]);
    expect(searchParams.get("path")).toBe("a b&c=d/2024");
    expect(searchParams.get("limit")).toBe("10");
    expect(searchParams.get("offset")).toBe("20");
  });

  it.each([{ limit: 0 }, { limit: 101 }, { limit: 1.5 }, { offset: -1 }])("rejects %j", async (args) => {
    await connect();
    const r = await callRaw("list_images", args);
    expect(r.isError).toBe(true);
    expect(requests).toEqual([]);
  });
});

describe("search_images", () => {
  it("sends q and limit, and no offset", async () => {
    await connect();
    const found = { results: [{ id: ID, original_filename: "café & co?.png" }], total: 1, query: "café & co?" };
    respond = (_rec, res) => {
      json(res, 200, found);
    };
    const r = await call("search_images", { query: "café & co?", limit: 5 });
    const { url } = apiRequests()[0];
    expect(url.pathname).toBe("/api/v1/images/search");
    expect([...url.searchParams.keys()].sort()).toEqual(["limit", "q"]);
    expect(url.searchParams.get("q")).toBe("café & co?");
    expect(url.searchParams.get("limit")).toBe("5");
    expect(r.body).toEqual({ success: true, ...found });
  });

  // The API has no offset. Ignoring one would hand back the first page as if it
  // were the next, so the schema is strict and the call fails before any request.
  it("refuses offset and sends nothing", async () => {
    await connect();
    const r = await callRaw("search_images", { query: "beach", offset: 20 });
    expect(r.isError).toBe(true);
    expect(apiRequests()).toHaveLength(0);
  });

  it.each([{ query: "" }, { query: "x".repeat(101) }, {}])("rejects %j", async (args) => {
    await connect();
    const r = await callRaw("search_images", args);
    expect(r.isError).toBe(true);
    expect(requests).toEqual([]);
  });
});

describe("get_image and delete_image", () => {
  const metadata = {
    id: ID,
    metadata: { hash: "f".repeat(64), original_filename: "a.png", size: 4, uploaded_at: "2025-01-01T00:00:00Z", mime_type: "image/png" },
    urls: { original: "o", webp: "w", avif: "a", jpeg: "j", png: "p" },
    visibility: "private",
    _links: { self: `/api/v1/images/${ID}`, delete: `/api/v1/images/${ID}` },
  };

  it("get_image returns the metadata fields only", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { ...metadata, internal_field: "dropped" });
    };
    const r = await call("get_image", { id: ID });
    expect(apiRequests()[0].method).toBe("GET");
    expect(apiRequests()[0].rawPath).toBe(`/api/v1/images/${ID}`);
    expect(r.body).toEqual({ success: true, ...metadata });
  });

  it("delete_image sends DELETE and returns the deleted paths", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { success: true, message: "Image deleted", deleted_paths: ["a.png"], deleted_at: "2025-01-01T00:00:00Z" });
    };
    const r = await call("delete_image", { id: ID });
    expect(apiRequests()[0].method).toBe("DELETE");
    expect(apiRequests()[0].rawPath).toBe(`/api/v1/images/${ID}`);
    expect(r.body).toEqual({
      success: true,
      message: "Image deleted successfully",
      deleted_paths: ["a.png"],
      deleted_at: "2025-01-01T00:00:00Z",
    });
  });

  // "../../v1/account" is 16 characters, so it passes the length check. Sent
  // raw, fetch resolves the dot segments and the request becomes
  // DELETE /api/v1/account.
  it.each(["get_image", "delete_image"])("%s encodes the ID as one path segment", async (tool) => {
    await connect();
    await call(tool, { id: "../../v1/account" });
    expect(apiRequests().map((q) => q.rawPath)).toEqual(["/api/v1/images/..%2F..%2Fv1%2Faccount"]);
  });

  it.each(["get_image", "delete_image"])("%s rejects an ID that is not 16 characters", async (tool) => {
    await connect();
    for (const id of ["abc", "a".repeat(17)]) {
      const r = await callRaw(tool, { id });
      expect(r.isError).toBe(true);
    }
    expect(requests).toEqual([]);
  });
});

describe("get_usage", () => {
  function usage(overrides: { storage_used_bytes?: number; max_storage_bytes?: number | null } = {}) {
    return {
      plan: "free",
      plan_name: "Free",
      plan_status: "active",
      subscription_ends_at: null,
      plan_limits: {
        max_uploads_per_month: 100,
        max_storage_bytes: overrides.max_storage_bytes === undefined ? 1024 * MB : overrides.max_storage_bytes,
        max_bandwidth_per_month: null,
        max_api_requests_per_month: 10000,
        max_transformations_per_month: 1000,
      },
      total_images: 50,
      storage_used_bytes: overrides.storage_used_bytes ?? 256 * MB,
      storage_used_mb: 0,
      storage_used_gb: 0,
      current_period: {
        period: "2025-01",
        period_start: 1735689600,
        period_end: 1738368000,
        uploads: 25,
        bandwidth_bytes: 1536,
        api_requests: 1234,
        transformations: 0,
      },
      credits: { storage_bytes: 0, api_requests: 0, transformations: 5 },
    };
  }

  it("formats usage against the plan limits", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, usage());
    };
    const r = await call("get_usage");
    expect(apiRequests()[0].rawPath).toBe("/api/v1/usage");
    expect(r.body).toEqual({
      success: true,
      plan: "free",
      plan_name: "Free",
      plan_status: "active",
      current_period: { period: "2025-01", start: 1735689600, end: 1738368000 },
      usage: {
        uploads: "25 / 100 uploads (25.0%)",
        storage: "256.00 MB used / 1.00 GB (25.0%)",
        bandwidth: "1,536 bytes (1.50 KB) (unlimited)",
        api_requests: "1,234 / 10,000 requests (12.3%)",
        transformations: "0 / 1,000 transformations (0.0%)",
      },
      total_images: 50,
      credits: { storage_bytes: 0, api_requests: 0, transformations: 5 },
    });
  });

  it.each([
    [0, "0 bytes used (unlimited)"],
    [1023, "1023 bytes used (unlimited)"],
    [1024, "1.00 KB used (unlimited)"],
    [MB - 1, "1024.00 KB used (unlimited)"],
    [MB, "1.00 MB used (unlimited)"],
    [1024 * MB, "1.00 GB used (unlimited)"],
  ])("storage of %d bytes with no limit reads %j", async (bytes, text) => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, usage({ storage_used_bytes: bytes, max_storage_bytes: null }));
    };
    const r = await call("get_usage");
    expect((r.body.usage as Record<string, string>).storage).toBe(text);
  });
});

describe("get_cdn_url", () => {
  it("builds the URL from every option", async () => {
    await connect();
    const r = await call("get_cdn_url", {
      username: "alice",
      filepath: "photos/beach.jpg",
      width: 800,
      height: 600,
      fit: "cover",
      quality: 85,
      format: "avif",
    });
    expect(r.body).toEqual({
      success: true,
      url: "https://img-src.io/i/alice/photos/beach.avif?w=800&h=600&fit=cover&q=85",
      parameters: {
        username: "alice",
        filepath: "photos/beach.jpg",
        width: 800,
        height: 600,
        fit: "cover",
        quality: 85,
        format: "avif",
      },
    });
    expect(requests).toEqual([]);
  });

  it("reports only the parameters the URL carries", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "beach", width: 400 });
    expect(r.body).toEqual({
      success: true,
      url: "https://img-src.io/i/alice/beach.webp?w=400",
      parameters: { username: "alice", filepath: "beach", width: 400, format: "webp" },
    });
  });

  it.each([
    ["archive.tar.gz", "archive.tar.webp"],
    [".hidden", ".hidden.webp"],
    ["photos/v1.2/beach", "photos/v1.2/beach.webp"],
    ["photos/v1.2/beach.png", "photos/v1.2/beach.webp"],
    ["photos/v1.2/.hidden", "photos/v1.2/.hidden.webp"],
    ["../../etc/passwd", "etc/passwd.webp"],
    ["/leading/slash.png", "leading/slash.webp"],
    ["%2e%2e%2fsecret.png", "secret.webp"],
  ])("filepath %j becomes %j", async (filepath, path) => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath });
    expect(r.body.url).toBe(`https://img-src.io/i/alice/${path}`);
  });

  it("accepts width and height up to the CDN's 8192", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", width: 8192, height: 8192 });
    expect(r.body.url).toBe("https://img-src.io/i/alice/a.webp?w=8192&h=8192");
  });

  it("strips characters outside [A-Za-z0-9_-] from the username", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "user@evil.com/../admin", filepath: "a" });
    expect(r.body.url).toBe("https://img-src.io/i/userevilcomadmin/a.webp");
  });

  it("rejects a username that sanitizes to nothing: INVALID_USERNAME", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "@@@", filepath: "a" });
    expect(r.isError).toBe(true);
    expect(r.body.error).toEqual({ code: "INVALID_USERNAME", message: "Username is empty after sanitization" });
  });

  it.each([
    { fit: "stretch" },
    { quality: 0 },
    { quality: 101 },
    { width: -100 },
    { height: 0 },
    // The CDN answers w or h above 8192 with 400.
    { width: 8193 },
    { height: 8193 },
    { format: "gif" },
    { filepath: "" },
  ])("rejects %j", async (bad) => {
    await connect();
    const r = await callRaw("get_cdn_url", { username: "alice", filepath: "a", ...bad });
    expect(r.isError).toBe(true);
  });

  it("writes every transformation under the CDN's query name, in a fixed order", async () => {
    await connect();
    const r = await call("get_cdn_url", {
      username: "alice",
      filepath: "photos/beach",
      lqip: true,
      strip: true,
      background: "#FFAA00",
      pad: 20,
      trim: true,
      saturation: 1.3,
      contrast: 1.1,
      brightness: 0.9,
      grayscale: true,
      flip: "h",
      rotate: 90,
      sharpen: 1,
      blur: 2.5,
      dpr: 2,
      quality: 70,
      fit: "cover",
      height: 300,
      width: 400,
      auto_format: true,
      format: "jpeg",
    });
    expect(r.body).toEqual({
      success: true,
      url:
        "https://img-src.io/i/alice/photos/beach.jpeg?w=400&h=300&fit=cover&q=70&dpr=2&blur=2.5&sharpen=1" +
        "&rotate=90&flip=h&grayscale=true&brightness=0.9&contrast=1.1&saturation=1.3&trim=true&pad=20" +
        "&bg=ffaa00&strip=true&lqip=true&auto=format",
      parameters: {
        username: "alice",
        filepath: "photos/beach",
        width: 400,
        height: 300,
        fit: "cover",
        quality: 70,
        dpr: 2,
        blur: 2.5,
        sharpen: 1,
        rotate: 90,
        flip: "h",
        grayscale: true,
        brightness: 0.9,
        contrast: 1.1,
        saturation: 1.3,
        trim: true,
        pad: 20,
        background: "ffaa00",
        strip: true,
        lqip: true,
        auto_format: true,
        format: "jpeg",
      },
    });
  });

  it("leaves false flags out of the URL and the parameters, and keeps zero values", async () => {
    await connect();
    const r = await call("get_cdn_url", {
      username: "alice",
      filepath: "a",
      grayscale: false,
      strip: false,
      trim: false,
      lqip: false,
      auto_format: false,
      saturation: 0,
      pad: 0,
    });
    expect(r.body).toEqual({
      success: true,
      url: "https://img-src.io/i/alice/a.webp?saturation=0&pad=0",
      parameters: { username: "alice", filepath: "a", saturation: 0, pad: 0, format: "webp" },
    });
  });

  it("crops with aspect_ratio and gravity when width and height are left out", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", aspect_ratio: "1:1", gravity: "north" });
    expect(r.body).toEqual({
      success: true,
      url: "https://img-src.io/i/alice/a.webp?ar=1:1&gravity=north",
      parameters: { username: "alice", filepath: "a", aspect_ratio: "1:1", gravity: "north", format: "webp" },
    });
    expect(new URL(r.body.url as string).searchParams.get("ar")).toBe("1:1");
  });

  // The CDN uses gravity only for the crop aspect_ratio makes without w or h,
  // and answers it anywhere else with 400.
  it.each([
    { gravity: "north" },
    { gravity: "north", width: 400 },
    { gravity: "south", aspect_ratio: "16:9", width: 400 },
    { gravity: "east", aspect_ratio: "16:9", height: 300 },
    { gravity: "center", aspect_ratio: "1:1", width: 400, height: 400 },
  ])("refuses gravity where the CDN would not use it: %j", async (args) => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", ...args });
    expect(r.isError).toBe(true);
    expect(r.body.error).toEqual({
      code: "INVALID_GRAVITY",
      message:
        "gravity only applies together with aspect_ratio and without width or height: it picks the part " +
        "an aspect_ratio crop keeps. Set aspect_ratio (e.g. '1:1') and leave width and height out, or leave gravity out.",
    });
  });

  it.each([
    [1, "1"],
    [1.13, "1.25"],
    [1.5, "1.5"],
    [2.625, "2.75"],
    [2.9, "3"],
    [3, "3"],
  ])("rounds dpr %j to the CDN's 0.25 step: dpr=%s", async (dpr, written) => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", width: 400, dpr });
    expect(r.body.url).toBe(`https://img-src.io/i/alice/a.webp?w=400&dpr=${written}`);
    expect((r.body.parameters as Record<string, unknown>).dpr).toBe(Number(written));
  });

  it("puts a preset first as the bare key p:name, before the values that override it", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", preset: "thumbnail", quality: 95 });
    expect(r.body).toEqual({
      success: true,
      url: "https://img-src.io/i/alice/a.webp?p:thumbnail&q=95",
      parameters: { username: "alice", filepath: "a", preset: "thumbnail", quality: 95, format: "webp" },
    });
    // How the CDN finds it: the first query key that starts with "p:".
    const keys = [...new URL(r.body.url as string).searchParams.keys()];
    expect(keys[0]).toBe("p:thumbnail");
  });

  it("encodes a preset name so it cannot add query parameters", async () => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", preset: "hero&w=9000#x" });
    expect(r.body.url).toBe("https://img-src.io/i/alice/a.webp?p:hero%26w%3D9000%23x");
    const params = new URL(r.body.url as string).searchParams;
    expect([...params.keys()]).toEqual(["p:hero&w=9000#x"]);
  });

  it.each([
    { width: 1, height: 1 },
    { quality: 1 },
    { quality: 100 },
    { dpr: 1 },
    { dpr: 3 },
    { blur: 0.3 },
    { blur: 10 },
    { sharpen: 0.1 },
    { sharpen: 10 },
    { rotate: 180 },
    { rotate: 270 },
    { flip: "v" },
    { brightness: 0.5 },
    { brightness: 2 },
    { contrast: 0.5 },
    { contrast: 2 },
    { saturation: 2 },
    { pad: 1000 },
    { aspect_ratio: "1000:1" },
    { aspect_ratio: "1:1000" },
    { background: "000000" },
    { preset: "p".repeat(50) },
  ])("accepts the CDN's limit %j", async (ok) => {
    await connect();
    const r = await call("get_cdn_url", { username: "alice", filepath: "a", ...ok });
    expect(r.isError).toBe(false);
    expect(r.body.success).toBe(true);
  });

  // Each value the CDN would answer with 400 is refused with the CDN's rule.
  it.each([
    [{ width: 1.5 }, "width must be an integer 1-8192 (pixels)"],
    [{ width: 8193 }, "width must be an integer 1-8192 (pixels)"],
    [{ height: 0 }, "height must be an integer 1-8192 (pixels)"],
    [{ quality: 101 }, "quality must be an integer 1-100"],
    [{ quality: 0.8 }, "quality must be an integer 1-100"],
    [{ dpr: 0.5 }, "dpr must be 1-3"],
    [{ dpr: 3.5 }, "dpr must be 1-3"],
    [{ blur: 0.2 }, "blur must be 0.3-10 (sigma)"],
    [{ blur: 50 }, "blur must be 0.3-10 (sigma)"],
    [{ sharpen: 0.05 }, "sharpen must be 0.1-10 (sigma)"],
    [{ sharpen: 15 }, "sharpen must be 0.1-10 (sigma)"],
    [{ rotate: 45 }, "rotate must be 90, 180 or 270 (degrees clockwise)"],
    [{ rotate: 0 }, "rotate must be 90, 180 or 270 (degrees clockwise)"],
    [{ rotate: 360 }, "rotate must be 90, 180 or 270 (degrees clockwise)"],
    [{ flip: "both" }, "flip must be h (left-right) or v (top-bottom)"],
    [{ flip: "horizontal" }, "flip must be h (left-right) or v (top-bottom)"],
    [{ brightness: 0.4 }, "brightness must be 0.5-2 (1 = unchanged)"],
    [{ brightness: 2.1 }, "brightness must be 0.5-2 (1 = unchanged)"],
    [{ contrast: 0.4 }, "contrast must be 0.5-2 (1 = unchanged)"],
    [{ contrast: 3 }, "contrast must be 0.5-2 (1 = unchanged)"],
    [{ saturation: -0.1 }, "saturation must be 0-2 (0 = grayscale, 1 = unchanged)"],
    [{ saturation: 2.1 }, "saturation must be 0-2 (0 = grayscale, 1 = unchanged)"],
    [{ pad: -1 }, "pad must be an integer 0-1000 (pixels)"],
    [{ pad: 1001 }, "pad must be an integer 0-1000 (pixels)"],
    [{ pad: 2.5 }, "pad must be an integer 0-1000 (pixels)"],
    [{ aspect_ratio: "16/9" }, "aspect_ratio must be two positive integers as width:height"],
    [{ aspect_ratio: "1.5:1" }, "aspect_ratio must be two positive integers as width:height"],
    [{ aspect_ratio: "0:1" }, "aspect_ratio values must be positive integers"],
    [{ aspect_ratio: "1:0" }, "aspect_ratio values must be positive integers"],
    [{ aspect_ratio: "1001:1" }, "aspect_ratio '1001:1' is too extreme. Maximum ratio is 1000:1"],
    [{ aspect_ratio: "1:1001" }, "aspect_ratio '1:1001' is too extreme. Maximum ratio is 1000:1"],
    [{ gravity: "top", aspect_ratio: "1:1" }, "gravity must be one of center, north, south, east, west, ne, nw, se, sw"],
    [{ background: "fff" }, "background must be a 6-digit hex color"],
    [{ background: "white" }, "background must be a 6-digit hex color"],
    [{ background: "gg0000" }, "background must be a 6-digit hex color"],
    [{ grayscale: "true" }, "expected boolean"],
    [{ preset: "" }, "preset must be a preset name, 1-50 characters"],
    [{ preset: "p".repeat(51) }, "preset must be a preset name, 1-50 characters"],
    // Names the tool does not take are refused, not dropped from the URL.
    [{ w: 400 }, 'Unrecognized key: "w"'],
    [{ crop: "top" }, 'Unrecognized key: "crop"'],
  ])("refuses %j with the rule", async (bad, rule) => {
    await connect();
    const r = await callRaw("get_cdn_url", { username: "alice", filepath: "a", ...bad });
    expect(r.isError).toBe(true);
    expect(r.text).toContain(rule);
  });

  it("describes each parameter in one line, with its query name and range", async () => {
    const c = await connect();
    const { tools } = await c.listTools();
    const tool = tools.find((t) => t.name === "get_cdn_url");
    const properties = (tool?.inputSchema.properties ?? {}) as Record<string, { description?: string }>;
    expect(Object.keys(properties).sort()).toEqual([
      "aspect_ratio", "auto_format", "background", "blur", "brightness", "contrast", "dpr", "filepath", "fit",
      "flip", "format", "gravity", "grayscale", "height", "lqip", "pad", "preset", "quality", "rotate",
      "saturation", "sharpen", "strip", "trim", "username", "width",
    ]);
    for (const [name, schema] of Object.entries(properties)) {
      expect(schema.description, name).toBeTruthy();
      expect(schema.description, name).not.toContain("\n");
    }
    expect(properties.aspect_ratio.description).toMatch(/^ar: /);
    expect(properties.background.description).toMatch(/^bg: /);
    expect(properties.preset.description).toMatch(/^p:name: /);
    expect(tool?.description).toContain("fit defaults to contain");
    expect(tool?.description).toContain("lqip, trim, aspect_ratio, resize, rotate, flip");
    expect(tool?.description).toContain("400");
  });
});

describe("image resources", () => {
  it("lists images from the first 100", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, {
        images: [
          { id: "id1", original_filename: "one.jpg", paths: ["a/one.jpg", "b/one.jpg"] },
          { id: "id2", original_filename: "two.png", paths: ["two.png"] },
        ],
      });
    };
    const { resources } = await client!.listResources();
    expect(apiRequests()[0].rawPath).toBe("/api/v1/images?limit=100");
    expect(resources).toEqual([
      { uri: "imgsrc://images/id1", name: "one.jpg", mimeType: "image/*", description: "Image: a/one.jpg, b/one.jpg" },
      { uri: "imgsrc://images/id2", name: "two.png", mimeType: "image/*", description: "Image: two.png" },
    ]);
  });

  it("lists nothing when the API fails", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 500, { error: { code: "INTERNAL_SERVER_ERROR", message: "x", status: 500 } });
    };
    expect((await client!.listResources()).resources).toEqual([]);
  });

  it("reads one image's metadata as JSON", async () => {
    await connect();
    respond = (_rec, res) => {
      json(res, 200, { id: ID, visibility: "public" });
    };
    const { contents } = await client!.readResource({ uri: `imgsrc://images/${ID}` });
    expect(apiRequests()[0].rawPath).toBe(`/api/v1/images/${ID}`);
    expect(contents).toHaveLength(1);
    expect(contents[0].mimeType).toBe("application/json");
    expect(JSON.parse((contents[0] as { text: string }).text)).toEqual({ id: ID, visibility: "public" });
  });

  it.each(["abc", "..%2F..%2Fv1%2Faccount"])("reads nothing for the ID %j and sends nothing", async (id) => {
    await connect();
    const { contents } = await client!.readResource({ uri: `imgsrc://images/${id}` });
    expect(contents).toEqual([]);
    expect(requests).toEqual([]);
  });

  it("reads nothing for an unknown image", async () => {
    await connect();
    const { contents } = await client!.readResource({ uri: `imgsrc://images/${ID}` });
    expect(contents).toEqual([]);
  });
});

describe("prompts", () => {
  async function promptText(name: string, args?: Record<string, string>): Promise<string> {
    const { messages } = await client!.getPrompt({ name, arguments: args });
    expect(messages).toHaveLength(1);
    expect(messages[0].role).toBe("user");
    return (messages[0].content as { text: string }).text;
  }

  it("lists the three prompts with their arguments", async () => {
    await connect();
    const { prompts } = await client!.listPrompts();
    expect(prompts.map((p) => [p.name, (p.arguments ?? []).map((a) => [a.name, a.required ?? false])])).toEqual([
      ["upload-and-share", [["imageUrl", true], ["width", false]]],
      ["check-usage", []],
      ["find-images", [["query", true]]],
    ]);
  });

  it("fills in the prompt templates", async () => {
    await connect();
    expect(await promptText("upload-and-share", { imageUrl: "https://example.com/p.jpg", width: "800" })).toBe(
      "Upload this image: https://example.com/p.jpg and resize to 800px width. Then give me the CDN URL."
    );
    expect(await promptText("upload-and-share", { imageUrl: "https://example.com/p.jpg" })).toBe(
      "Upload this image: https://example.com/p.jpg. Then give me the CDN URL."
    );
    expect(await promptText("check-usage")).toBe(
      "Check my img-src.io usage stats and let me know if I'm close to any limits."
    );
    expect(await promptText("find-images", { query: "vacation" })).toBe(
      'Find all my images matching "vacation" and show me the results.'
    );
  });
});

describe("sanitizePath", () => {
  it.each([
    ["../../../etc/passwd", "etc/passwd"],
    ["foo/../bar", "foo/bar"],
    ["foo/../../bar", "foo/bar"],
    ["..\\..\\windows", "windows"],
    ["/foo/bar", "foo/bar"],
    ["///foo", "foo"],
    ["foo//bar///baz", "foo/bar/baz"],
    ["photos/vacation/beach.jpg", "photos/vacation/beach.jpg"],
    ["..", ""],
    ["../..", ""],
    ["..../secret", "..../secret"],
    ["%2e%2e%2fetc/passwd", "etc/passwd"],
    ["%2e%2e/%2e%2e/secret", "secret"],
    ["foo%2f%2e%2e%2fbar", "foo/bar"],
    ["%xyz/test", "%xyz/test"],
  ])("%j -> %j", (input, output) => {
    expect(sanitizePath(input)).toBe(output);
  });
});
