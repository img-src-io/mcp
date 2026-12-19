# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

This is the **@img-src/mcp-server** — an MCP (Model Context Protocol) server that enables AI assistants to interact with the img-src.io image processing API programmatically.

## Commands

```bash
pnpm install          # Install dependencies
pnpm build            # Build TypeScript to dist/
pnpm start            # Start MCP server (stdio transport)
pnpm test             # Run tests with Vitest
pnpm type-check       # TypeScript type checking
pnpm lint             # ESLint
```

### CI Checks (what PR builds run)

```bash
pnpm build && pnpm lint && pnpm type-check && pnpm test
```

CI matrix: Node.js 20, 22 on ubuntu-latest.

## Architecture

### Single-file Structure

```
src/
├── index.ts             # Entry point: reads env, connects createServer() to stdio
├── server.ts            # createServer(): tools, resources, prompts, API client
├── server.test.ts       # createServer() in-process vs a fake API on loopback
├── server.integration.test.ts  # Built dist/index.js over stdio vs a fake API
├── safe-fetch.ts        # SSRF guard and fetch for upload_image `url`
└── safe-fetch.test.ts   # Tests (real loopback server, faked DNS only)
```

### SSRF guard (`safe-fetch.ts`)

`upload_image` with `url` fetches through `safeGet`, never global `fetch`. A string check on the URL is not enough: a public name like `127.0.0.1.nip.io` resolves to loopback (the 0.2.10 bypass). `safeGet` passes a `lookup` hook to `http(s).get` that resolves every address and fails the connection if any is private or reserved, so the socket connects only to an address that passed and DNS rebinding has no gap between check and connect. IP literals skip the lookup hook, so `isAllowedUrl` checks them with the same `isBlockedAddress`. Redirect targets go through `safeGet` again. Do not replace this with "resolve, then `fetch()`": `fetch` resolves the name a second time.

### Key Dependencies

- `@modelcontextprotocol/sdk` — MCP SDK for server implementation
- `zod` — Runtime schema validation

### Available Tools

| Tool | Description |
|------|-------------|
| `upload_image` | Upload image from local file or URL |
| `list_images` | List images in folder with pagination |
| `search_images` | Search by original filename (no offset: the API has none) |
| `get_image` | Get image metadata by ID |
| `delete_image` | Delete an image |
| `get_usage` | View usage statistics |
| `get_settings` | Get account settings |
| `get_cdn_url` | Generate a CDN URL with any transformation the CDN supports |

### Configuration

The server requires `IMG_SRC_API_KEY` environment variable:

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key"
      }
    }
  }
}
```

## Testing

Uses **Vitest** for testing. Both server test files run the real server against a fake img-src API, an HTTP server on loopback, and check the request each tool sent and the result it returned. Do not mock `fetch` or reimplement a handler in a test: that cannot catch a mismatch between what a tool sends and what the API reads.

- `server.test.ts` calls `createServer()` in-process over `InMemoryTransport`. Its options are the test seams: `timeoutMs` makes the timeout tests take 50 ms, and `imageLookup` pins `upload_image` `url` downloads to the loopback server (the default lookup refuses loopback).
- `server.integration.test.ts` spawns the built `dist/index.js` over stdio, so it checks the bin, the env wiring and the reported version. Run `pnpm build` before `pnpm test`; CI already does.

`vitest.config.js` limits tests to `src/`, and `pnpm build` uses `tsconfig.build.json`, which leaves the test files out of `dist/`. Before that, vitest ran every test twice (once from `dist/`) and the npm package shipped the compiled tests.

Two such mismatches shipped until 0.2.12: `upload_image` used the last segment of `target_path` as the filename (the API treats `target_path` as a folder, so `photos/2024` stored `photos/2024/2024`), and `list_images` sent `folder=` while the API reads `path=`, so the folder filter was ignored.

Three more were found when `server.test.ts` replaced the mocked tests: `search_images` sent an `offset` the search endpoint never reads; `get_image`, `delete_image` and the image resource put the ID into the path unencoded, so the 16-character ID `../../v1/account` became `DELETE /api/v1/account`; and API errors dropped `retry_after` (429), `details` (400) and `existing_image` (409).

0.2.13 refuses `offset` on `search_images` (`.strict()` schema) instead of ignoring it. 0.2.14 fixed four inputs that produced a wrong result without an error:

- `get_cdn_url` took a dot in a folder name as the extension, so `photos.2024/beach` produced a broken URL. Only a dot after the last `/` counts.
- `upload_image` `data` that was not valid base64 decoded to garbage and was uploaded. It must round-trip, or the tool returns `INVALID_BASE64`.
- `data` uploads are named `image.<ext>` from `mimeType` through `extensionForMimeType` (`svg+xml` → `svg`, `x-tga` → `tga`, unknown → `bin`). The API names the stored file after this name and falls back to its extension when the bytes carry no signature (TGA), so `image.svg+xml` broke both.
- `width` and `height` above 8192 are rejected, not clamped. The CDN then ignored a `w` or `h` above its `MAX_DIMENSION` (8192) with no error, so the URL would not resize; it now answers `400`. Change `MAX_CDN_DIMENSION` only together with the CDN.

### get_cdn_url mirrors the CDN's URL parser

`get_cdn_url` takes every transformation the CDN reads (width, height, fit, quality, format, auto_format, dpr, aspect_ratio, gravity, blur, sharpen, rotate, flip, grayscale, brightness, contrast, saturation, trim, pad, background, strip, lqip, preset) and writes each under the CDN's query name (`w`, `h`, `q`, `ar`, `bg`, `auto=format`, `?p:name`). The CDN answers a bad value of any of them with `400` and a hint instead of ignoring it, so the tool refuses the same values with the same rule:

- Ranges live in the Zod schema (`cdnNumber`/`cdnInteger` and the `MAX_CDN_*` constants), so they reach the client's JSON Schema. `aspect_ratio` must be `W:H` integers no more extreme than 1000:1.
- `gravity` only works with `aspect_ratio` and without `width` and `height`. Anywhere else the CDN answers `400`, and the tool returns `INVALID_GRAVITY`. The tool applies this with a preset too, although a preset could supply the `ar` and the CDN would then accept the URL.
- `dpr` is rounded to the CDN's 0.25 step before it goes into the URL. A `false` flag is the CDN's default and stays out of the URL.
- A preset is written first as the bare key `p:<name>`, with the name percent-encoded, because the CDN takes the first `p:` key.
- `parameters` in the result lists only what the URL carries.
- The schema is `.strict()`, like `search_images`: a name it does not take (`w`, `crop`) is an error. Without it Zod drops the key and the URL comes back without that transformation.

Change a range only together with the CDN. `server.test.ts` pins each limit from both sides (`accepts the CDN's limit`, `refuses ... with the rule`).

```bash
pnpm test                    # Run all tests
pnpm test -- --watch         # Watch mode
```

## CD/Publishing

The server is published to npm automatically when a git tag is pushed.

### Release Process

```bash
# 1. Update version in package.json and in both version fields of server.json
# 2. Commit the version bump (through a pull request to main)
# 3. Tag and push to trigger publish
git tag v1.0.0
git push origin v1.0.0
```

### Publish Workflow (`.github/workflows/publish.yml`)

1. Runs full test suite across Node.js 20, 22
2. Validates git tag matches `package.json` version (fails if mismatch)
3. Publishes to npm with Trusted Publishing (OIDC, provenance attached automatically)
4. Creates a GitHub Release with auto-generated notes

**Requirements:**
- A Trusted Publisher on npmjs.com for `@img-src/mcp-server`: GitHub Actions, `img-src-io/mcp`, workflow `publish.yml`. There is no `NPM_TOKEN`; npm write tokens expire within 90 days, and the old one lapsed silently between releases.
- npm >= 11.5.1 in the publish job (Node 24 bundles it), and no `registry-url` in `setup-node`, whose `.npmrc` expects `NODE_AUTH_TOKEN`
- Tag format: `v*` (e.g., `v1.0.0`)
- Tag version must match `package.json` version exactly

**Permissions:** `contents: write` (GitHub releases), `id-token: write` (npm provenance)

## Supported Runtimes

Node.js 20+. Uses stdio transport for MCP communication.

## Pull Requests

Write PR titles and bodies in English. The body follows `.github/PULL_REQUEST_TEMPLATE.md`: Summary, Problem, Changes, Testing, Compatibility, Not covered, Follow-ups, Checklist. Drop sections that do not apply.
