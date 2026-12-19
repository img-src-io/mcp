# img-src MCP Server

Model Context Protocol (MCP) server for [img-src.io](https://img-src.io) image hosting API.

This server enables AI assistants like Claude to interact with your img-src.io account - uploading, searching, listing, and managing images directly through natural language.

## Installation

```bash
pnpm add -g @img-src/mcp-server
```

Or run directly with pnpm dlx:

```bash
pnpm dlx @img-src/mcp-server
```

## Configuration

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `IMG_SRC_API_KEY` | Yes | Your img-src.io API key (starts with `imgsrc_`) |
| `IMG_SRC_API_URL` | No | API base URL (default: `https://api.img-src.io`) |

### Getting an API Key

1. Log in to [img-src.io](https://img-src.io)
2. Go to Settings > API Keys
3. Create a new API key
4. Copy the key (it starts with `imgsrc_`)

## Usage with Claude Desktop

Add to your Claude Desktop configuration (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

## Usage with Claude Code

Add to your project's `.mcp.json` (project-scoped) or `~/.claude/mcp.json` (global):

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

Or add it via the CLI:

```bash
claude mcp add img-src -- npx @img-src/mcp-server
```

Then set the API key in your environment or `.env` file:

```bash
export IMG_SRC_API_KEY=imgsrc_your_api_key_here
```

## Usage with Cursor

1. Open Cursor Settings (`Cmd+,` on macOS / `Ctrl+,` on Windows/Linux)
2. Navigate to **Features > MCP Servers**
3. Click **"Add new MCP server"**
4. Enter the following configuration:
   - **Name**: `img-src`
   - **Type**: `command`
   - **Command**: `npx @img-src/mcp-server`

5. Add the environment variable `IMG_SRC_API_KEY` with your API key.

Alternatively, create or edit `.cursor/mcp.json` in your project root:

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

## Usage with VS Code (GitHub Copilot)

Create `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "img-src": {
      "type": "stdio",
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

Or add via CLI:

```bash
code --add-mcp '{"name":"img-src","command":"npx","args":["@img-src/mcp-server"],"env":{"IMG_SRC_API_KEY":"imgsrc_your_api_key_here"}}'
```

> **Note:** VS Code uses `"servers"` (not `"mcpServers"`) and requires `"type": "stdio"`.

## Usage with Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

## Usage with Cline

Open the Cline extension in VS Code, click the **MCP Servers** icon > **Configure MCP Servers**, then add:

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

## Usage with Zed

Add to your Zed settings (`~/.config/zed/settings.json`):

```json
{
  "context_servers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

> **Note:** Zed uses `"context_servers"` as the key, embedded within the main `settings.json`.

## Usage with JetBrains IDEs

In IntelliJ IDEA, WebStorm, PyCharm, or other JetBrains IDEs:

1. Go to **Settings > Tools > AI Assistant > Model Context Protocol (MCP)**
2. Click **+** (Add) and paste:

```json
{
  "mcpServers": {
    "img-src": {
      "command": "npx",
      "args": ["@img-src/mcp-server"],
      "env": {
        "IMG_SRC_API_KEY": "imgsrc_your_api_key_here"
      }
    }
  }
}
```

## Available Tools

### upload_image

Upload an image from a local file, URL, or base64 data to your img-src.io account.

```
Upload ~/Photos/sunset.jpg to img-src as photos/vacation/sunset.jpg
```

**Parameters:**
- `file_path` (optional): Local file path to upload (recommended for large files)
- `url` (optional): URL of the image to upload
- `data` (optional): Base64-encoded image data, standard or URL-safe. Anything else, including a `data:` URL prefix, is rejected with `INVALID_BASE64`.
- `mimeType` (optional): MIME type of the image (required when using `data`). It sets the file name's extension: `image/svg+xml` gives `image.svg`, `image/png` gives `image.png`.
- `target_path` (optional): Folder to store the image in (e.g., `photos/2024`). The filename always comes from the source: the local file name, the last segment of the URL, or `image.<ext>` for `data`.

Note: One of `file_path`, `url`, or `data` must be provided.

### list_images

List images in your account, optionally within a specific folder.

```
List my img-src images in the photos/vacation folder
```

**Parameters:**
- `folder` (optional): Folder path to list
- `limit` (optional): Max items to return (default: 50)
- `offset` (optional): Items to skip for pagination

### search_images

Search for images by original filename (case-insensitive substring match). Returns the newest matches.

```
Search for img-src images containing "beach"
```

**Parameters:**
- `query` (required): Text to find in filenames
- `limit` (optional): Max results, 1-100 (default: 20)

Search has no pagination. To see more results, raise `limit` or narrow the query. Passing `offset` is an error.

### get_image

Get detailed metadata for a specific image.

```
Get details for my img-src image abcdef1234567890
```

**Parameters:**
- `id` (required): 16-character image ID, as returned by `upload_image`, `list_images` or `search_images`

### delete_image

Permanently delete an image.

```
Delete my img-src image abcdef1234567890
```

**Parameters:**
- `id` (required): 16-character image ID to delete

### get_usage

View your current usage statistics.

```
Show my img-src usage stats
```

### get_settings

Get your account settings and configuration.

```
What are my img-src account settings?
```

### get_cdn_url

Generate a CDN URL with optional image transformations. The tool takes every transformation the CDN supports and writes it under the CDN's query name (`width` → `w`, `aspect_ratio` → `ar`, `background` → `bg`, `preset` → `?p:name`). It refuses a value outside the CDN's range with the CDN's rule, because the CDN would answer that URL with `400`. The `parameters` it returns list only the values the URL carries.

```
Generate an img-src CDN URL for john/photos/beach.jpg resized to 800x600
Make a square crop of john/photos/beach.jpg that keeps the top
```

**Parameters:**

| Parameter | Query | Values |
|-----------|-------|--------|
| `username` (required) | path | Image owner's username |
| `filepath` (required) | path | Image path; any extension is replaced by `format` |
| `width`, `height` | `w`, `h` | Integer 1-8192. Alone, the other side follows the aspect ratio. |
| `fit` | `fit` | `contain` (default: fits inside, no padding), `cover` (centered crop), `fill` (stretch), `scale-down` (shrink only) |
| `quality` | `q` | Integer 1-100 (default 80) |
| `format` | extension | `webp` (default), `avif` (max 8 megapixels), `jpeg`, `png`, `jxl` |
| `auto_format` | `auto=format` | `true`: the CDN picks the format from the browser's `Accept` header |
| `dpr` | `dpr` | 1-3, rounded to 0.25. Multiplies `width` and `height` (max 8192). |
| `aspect_ratio` | `ar` | `W:H` integers, e.g. `16:9`, at most 1000:1. Alone it reshapes the full image; with `width` or `height` it supplies the other side; with both it is ignored. |
| `gravity` | `gravity` | `center`, `north`, `south`, `east`, `west`, `ne`, `nw`, `se`, `sw`. Only with `aspect_ratio` and without `width` and `height`; otherwise the tool returns `INVALID_GRAVITY`, as the CDN would answer `400`. |
| `blur` | `blur` | Gaussian sigma 0.3-10 |
| `sharpen` | `sharpen` | Sigma 0.1-10 |
| `rotate` | `rotate` | `90`, `180`, `270` (clockwise) |
| `flip` | `flip` | `h` (left-right), `v` (top-bottom) |
| `grayscale` | `grayscale=true` | `true` |
| `brightness`, `contrast` | same | 0.5-2, 1 = unchanged |
| `saturation` | `saturation` | 0-2, 0 = grayscale, 1 = unchanged |
| `trim` | `trim=true` | `true`: remove a uniform border |
| `pad` | `pad` | Integer 0-1000 pixels, added last |
| `background` | `bg` | 6-digit hex, e.g. `ffffff`; a leading `#` is dropped |
| `strip` | `strip=true` | `true`: remove EXIF, XMP and IPTC metadata |
| `lqip` | `lqip=true` | `true`: low-quality placeholder |
| `preset` | `?p:name` | Saved preset name, 1-50 characters (Pro). The other parameters override its values. |

A `false` flag is the CDN's default and is left out of the URL. A parameter name not in this table is an error rather than being dropped. The CDN applies the operations in a fixed order: EXIF orientation, `lqip`, `trim`, `aspect_ratio`, resize, `rotate`, `flip`, `grayscale`, `brightness`, `contrast`, `saturation`, `blur`, `sharpen`, `pad`.

## Resources

The MCP server exposes your images as resources that Claude can access directly:

- **URI format**: `imgsrc://images/{imageId}`
- **Content**: JSON metadata including dimensions, formats, and CDN URLs

Claude can list and read these resources to understand what images you have and their properties.

## Prompts

Pre-built prompts for common workflows:

### upload-and-share
Upload an image and get shareable CDN URLs.
- Arguments: `imageUrl` (required), `width` (optional)

### check-usage
Check account usage and storage status.
- No arguments required

### find-images
Search for images by keyword.
- Arguments: `query` (required)

## Example Conversations

### Upload and share an image

> User: Upload ~/Photos/sunset.jpg to img-src and give me a resized URL

> Claude: I'll upload that image and generate a CDN URL for you.
>
> [Uses upload_image tool]
>
> Image uploaded successfully! Here's a resized CDN URL:
> https://img-src.io/i/yourname/sunset.webp?w=1200&q=85

### Search and organize

> User: Find all my beach photos

> Claude: [Uses search_images with query "beach"]
>
> Found 5 beach photos:
> 1. photos/vacation/beach-sunset.jpg
> 2. photos/summer/beach-party.png
> ...

### Check usage

> User: How much storage am I using?

> Claude: [Uses get_usage tool]
>
> Your img-src.io usage:
> - Storage: 245 MB / 500 MB (49%)
> - Uploads: 67 / 100 this month
> - Bandwidth: 1.2 GB / 1 GB (120% - consider upgrading!)

## Development

```bash
# Install dependencies
pnpm install

# Build
pnpm build

# Run locally
IMG_SRC_API_KEY=imgsrc_xxx pnpm start

# Type check
pnpm type-check

# Run tests
pnpm test
```

## License

MIT
