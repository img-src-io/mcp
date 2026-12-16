#!/usr/bin/env node

/**
 * img-src.io MCP Server entry point (stdio transport).
 *
 * Environment Variables:
 *   IMG_SRC_API_KEY - Required. API key with 'imgsrc_' prefix
 *   IMG_SRC_API_URL - Optional. API base URL (default: https://api.img-src.io)
 */

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.js";

async function main() {
  const server = createServer({
    apiUrl: process.env.IMG_SRC_API_URL ?? "https://api.img-src.io",
    apiKey: process.env.IMG_SRC_API_KEY,
  });
  await server.connect(new StdioServerTransport());

  // Log to stderr so it doesn't interfere with MCP protocol on stdout
  console.error("img-src MCP server started");
}

main().catch((err: unknown) => {
  console.error("Failed to start MCP server:", err);
  process.exit(1);
});
