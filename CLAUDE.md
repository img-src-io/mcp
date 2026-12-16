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
├── index.ts             # Main MCP server implementation
├── index.test.ts        # Tests
├── server.integration.test.ts  # Built server vs a fake API on loopback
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
| `search_images` | Search by filename/path |
| `get_image` | Get image metadata by ID |
| `delete_image` | Delete an image |
| `get_usage` | View usage statistics |
| `get_settings` | Get account settings |
| `get_cdn_url` | Generate CDN URL with transformations |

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

Uses **Vitest** for testing. `index.test.ts` mocks `fetch` and reimplements the handlers, so it cannot catch a mismatch between what a tool sends and what the API reads. `server.integration.test.ts` covers that: it spawns `dist/index.js` over stdio against a fake API on loopback and checks the requests (upload form fields, list query names, reported version). It runs the build, so run `pnpm build` before `pnpm test`; CI already does.

Two such mismatches shipped until 0.2.12: `upload_image` used the last segment of `target_path` as the filename (the API treats `target_path` as a folder, so `photos/2024` stored `photos/2024/2024`), and `list_images` sent `folder=` while the API reads `path=`, so the folder filter was ignored.

```bash
pnpm test                    # Run all tests
pnpm test -- --watch         # Watch mode
```

## CD/Publishing

The server is published to npm automatically when a git tag is pushed.

### Release Process

```bash
# 1. Update version in package.json
# 2. Commit the version bump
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
