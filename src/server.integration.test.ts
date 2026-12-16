// Runs the built server (dist/index.js, so `pnpm build` first) over stdio
// against a fake img-src API on loopback, and checks the HTTP requests it
// sends. index.test.ts mocks fetch and reimplements the handlers, so it cannot
// see a mismatch between what the tools send and what the API reads.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const SERVER_JS = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const PACKAGE_JSON = fileURLToPath(new URL("../package.json", import.meta.url));

interface Recorded {
  method: string;
  url: URL;
  form?: FormData;
}

async function readForm(req: IncomingMessage): Promise<FormData> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return new Request("http://local/", {
    method: "POST",
    headers: { "content-type": req.headers["content-type"] ?? "" },
    body: Buffer.concat(chunks),
  }).formData();
}

describe("server against a fake API", () => {
  let api: Server;
  let client: Client;
  const requests: Recorded[] = [];
  const dir = mkdtempSync(join(tmpdir(), "mcp-int-"));

  beforeAll(async () => {
    if (!existsSync(SERVER_JS)) throw new Error(`${SERVER_JS} not found: run \`pnpm build\` first`);

    api = createServer((req, res) => {
      void (async () => {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        const rec: Recorded = { method: req.method ?? "", url };
        if (req.method === "POST") rec.form = await readForm(req);
        requests.push(rec);
        res.setHeader("content-type", "application/json");
        if (req.method === "POST" && url.pathname === "/api/v1/images") {
          res.end(JSON.stringify({ id: "abcdef1234567890", is_new: true, paths: [] }));
        } else if (req.method === "GET" && url.pathname === "/api/v1/images") {
          res.end(JSON.stringify({ images: [], folders: [], total: 0, limit: 50, offset: 0, has_more: false }));
        } else {
          res.statusCode = 404;
          res.end(JSON.stringify({ error: { code: "NOT_FOUND", message: "not found" } }));
        }
      })();
    });
    await new Promise<void>((ok) => api.listen(0, "127.0.0.1", ok));
    const address = api.address();
    const port = typeof address === "object" && address ? address.port : 0;

    client = new Client({ name: "integration-test", version: "0.0.0" });
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [SERVER_JS],
        env: {
          PATH: process.env.PATH ?? "",
          IMG_SRC_API_KEY: "imgsrc_test",
          IMG_SRC_API_URL: `http://127.0.0.1:${String(port)}`,
        },
        stderr: "ignore",
      })
    );
  }, 20_000);

  afterAll(async () => {
    await client.close();
    await new Promise((ok) => api.close(ok));
  });

  async function callAndCapture(name: string, args: Record<string, unknown>): Promise<Recorded> {
    const before = requests.length;
    const result = await client.callTool({ name, arguments: args });
    expect(result.isError ?? false).toBe(false);
    expect(requests.length).toBe(before + 1);
    return requests[before];
  }

  function uploadedFile(rec: Recorded): File {
    const file = rec.form?.get("file");
    if (!(file instanceof File)) throw new Error("no file part in the upload");
    return file;
  }

  it("reports the package version", () => {
    const pkg = JSON.parse(readFileSync(PACKAGE_JSON, "utf8")) as { version: string };
    expect(client.getServerVersion()?.version).toBe(pkg.version);
  });

  it("upload_image file_path + target_path: folder is target_path, name comes from the file", async () => {
    const path = join(dir, "sunset.jpg");
    writeFileSync(path, Buffer.from([0xff, 0xd8, 0xff, 0xe0]));
    const rec = await callAndCapture("upload_image", { file_path: path, target_path: "photos/2024" });
    expect(rec.form?.get("target_path")).toBe("photos/2024");
    expect(uploadedFile(rec).name).toBe("sunset.jpg");
  });

  it("upload_image file_path alone sends no target_path", async () => {
    const path = join(dir, "plain.png");
    writeFileSync(path, Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    const rec = await callAndCapture("upload_image", { file_path: path });
    expect(rec.form?.has("target_path")).toBe(false);
    expect(uploadedFile(rec).name).toBe("plain.png");
  });

  it("upload_image data + target_path: name comes from the mime type", async () => {
    const rec = await callAndCapture("upload_image", {
      data: Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString("base64"),
      mimeType: "image/png",
      target_path: "a/b",
    });
    expect(rec.form?.get("target_path")).toBe("a/b");
    expect(uploadedFile(rec).name).toBe("image.png");
  });

  it("list_images sends folder as the API's `path` query", async () => {
    const rec = await callAndCapture("list_images", { folder: "photos/2024", limit: 5 });
    expect(rec.url.pathname).toBe("/api/v1/images");
    expect(rec.url.searchParams.get("path")).toBe("photos/2024");
    expect(rec.url.searchParams.has("folder")).toBe(false);
    expect(rec.url.searchParams.get("limit")).toBe("5");
  });
});
