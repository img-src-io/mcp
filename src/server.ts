/**
 * img-src.io MCP Server
 *
 * Provides Model Context Protocol tools for interacting with the img-src.io
 * image hosting and CDN API. Enables AI models to upload, list, search,
 * and manage images programmatically.
 *
 * index.ts reads the environment and connects this server to stdio; tests
 * call createServer() directly.
 */

import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createRequire } from "node:module";
import type { LookupFunction } from "node:net";
import { readFile, stat } from "node:fs/promises";
import { resolve, extname, basename } from "node:path";
import { z } from "zod";
import { BlockedUrlError, ResponseTooLargeError, safeGet } from "./safe-fetch.js";
import type { SafeResponse } from "./safe-fetch.js";

// =============================================================================
// Image File Utilities
// =============================================================================

/**
 * Allowed image extensions and their MIME types
 */
const IMAGE_MIME_TYPES: Record<string, string> = {
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".avif": "image/avif",
  ".bmp": "image/bmp",
  ".tiff": "image/tiff",
  ".tif": "image/tiff",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
  ".heic": "image/heic",
  ".heif": "image/heif",
  ".jxl": "image/jxl",
};

/**
 * Get MIME type from file extension
 */
function getMimeTypeFromPath(filePath: string): string | null {
  const ext = extname(filePath).toLowerCase();
  return IMAGE_MIME_TYPES[ext] ?? null;
}

/**
 * Extensions for MIME types whose subtype is not itself the extension. The API
 * names the stored file after the uploaded file name, and falls back to its
 * extension when the bytes carry no signature (TGA), so a `data` upload needs
 * an extension the API knows (api/src/lib/image-format.ts).
 */
const MIME_SUBTYPE_EXTENSIONS: Record<string, string> = {
  "svg+xml": "svg",
  "x-icon": "ico",
  "vnd.microsoft.icon": "ico",
  "x-ms-bmp": "bmp",
  "x-tga": "tga",
  "x-portable-anymap": "pnm",
  "x-portable-bitmap": "pbm",
  "x-portable-graymap": "pgm",
  "x-portable-pixmap": "ppm",
  "vnd.radiance": "hdr",
  "x-exr": "exr",
};

/**
 * File name extension for a MIME type: the mapped one, else the subtype when
 * it is a plain token (image/png -> png), else "bin".
 */
function extensionForMimeType(mimeType: string): string {
  const subtype = mimeType.split(";")[0].trim().toLowerCase().split("/")[1] ?? "";
  return MIME_SUBTYPE_EXTENSIONS[subtype] ?? (/^[a-z0-9]+$/.test(subtype) ? subtype : "bin");
}

/**
 * Decode base64 (standard or URL-safe, padding optional, whitespace ignored),
 * or return null when `data` is not base64 or decodes to nothing.
 * Buffer.from(x, "base64") never throws: it skips characters it does not
 * know, so only a round trip shows that nothing was dropped.
 */
function decodeBase64(data: string): Buffer | null {
  const normalized = data
    .replace(/\s+/g, "")
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .replace(/={1,2}$/, "");
  const decoded = Buffer.from(normalized, "base64");
  const intact = decoded.toString("base64").replace(/=+$/, "") === normalized;
  return intact && decoded.length > 0 ? decoded : null;
}

/**
 * Check if file path is a valid image file
 */
function isAllowedImagePath(filePath: string): { allowed: boolean; reason?: string } {
  const ext = extname(filePath).toLowerCase();

  if (!ext) {
    return { allowed: false, reason: "File has no extension" };
  }

  if (!IMAGE_MIME_TYPES[ext]) {
    return { allowed: false, reason: `Extension '${ext}' is not a supported image format` };
  }

  return { allowed: true };
}

// =============================================================================
// Configuration
// =============================================================================

// dist/server.js and src/server.ts both sit one level below package.json, which npm always ships.
const { version: PACKAGE_VERSION } = createRequire(import.meta.url)("../package.json") as { version: string };
const API_TIMEOUT_MS = 30000; // 30 seconds
const MAX_IMAGE_SIZE = 5 * 1024 * 1024; // 5MB
// get_cdn_url accepts exactly what the CDN's URL parser accepts. The CDN
// answers any other value of these parameters with 400, so a value outside
// these ranges is refused here with the same rule instead of building a URL
// that fails. Change them only together with the CDN.
const MAX_CDN_DIMENSION = 8192;
const MAX_CDN_PAD = 1000;
const MAX_CDN_ASPECT_RATIO = 1000;
const CDN_DPR_STEP = 0.25;
const CDN_GRAVITY_VALUES = ["center", "north", "south", "east", "west", "ne", "nw", "se", "sw"] as const;
const CDN_ROTATE_VALUES = [90, 180, 270] as const;

export interface ServerOptions {
  /** API base URL, e.g. https://api.img-src.io */
  apiUrl: string;
  /** API key with the `imgsrc_` prefix. Without it every API tool returns MISSING_API_KEY. */
  apiKey: string | undefined;
  /** Timeout for each API request and image download. Default 30 seconds. */
  timeoutMs?: number;
  /**
   * Socket lookup for `upload_image` with `url`. Defaults to the SSRF-safe DNS
   * lookup in safe-fetch.ts; tests pin it to a loopback server.
   */
  imageLookup?: LookupFunction;
}

interface Context {
  apiUrl: string;
  apiKey: string | undefined;
  timeoutMs: number;
  imageLookup: LookupFunction | undefined;
}

// =============================================================================
// Utilities
// =============================================================================

/**
 * Sanitize filepath to prevent path traversal attacks
 */
export function sanitizePath(path: string): string {
  // Decode URL-encoded characters first to catch encoded path traversal
  let decoded = path;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    // Keep original if decoding fails (e.g., invalid encoding)
  }

  // Split path into segments, filter out dangerous ones, rejoin
  // This completely removes ".." segments regardless of nesting
  return decoded
    .split(/[/\\]+/)
    .filter((segment) => segment !== ".." && segment !== "." && segment !== "")
    .join("/");
}

// =============================================================================
// API Client
// =============================================================================

interface ApiError {
  code: string;
  message: string;
  status: number;
  /** Any other fields the API sent, e.g. `retry_after` (429), `details` (400), `existing_image` (409). */
  [extra: string]: unknown;
}

interface ApiResponse<T> {
  data?: T;
  error?: ApiError;
}

async function apiRequest<T>(
  ctx: Context,
  method: string,
  path: string,
  body?: unknown,
  isFormData = false
): Promise<ApiResponse<T>> {
  if (!ctx.apiKey) {
    return {
      error: {
        code: "MISSING_API_KEY",
        message:
          "IMG_SRC_API_KEY environment variable is not set. Please set it to your img-src.io API key.",
        status: 401,
      },
    };
  }

  const headers: Record<string, string> = {
    Authorization: `Bearer ${ctx.apiKey}`,
  };

  if (!isFormData && body) {
    headers["Content-Type"] = "application/json";
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => {
    controller.abort();
  }, ctx.timeoutMs);

  try {
    const response = await fetch(`${ctx.apiUrl}${path}`, {
      method,
      headers,
      body: isFormData ? (body as FormData) : body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    let data: unknown;
    try {
      data = await response.json();
    } catch (parseError) {
      return {
        error: {
          code: "JSON_PARSE_ERROR",
          message: `Failed to parse API response: ${parseError instanceof Error ? parseError.message : "Invalid JSON"}`,
          status: response.status,
        },
      };
    }

    if (!response.ok) {
      // Keep the API's extra fields: a 429 carries `retry_after`, a 400 `details`,
      // and a 409 on upload the `existing_image` the caller needs to go on.
      const body = (typeof data === "object" && data !== null ? data : {}) as {
        error?: unknown;
        existing_image?: unknown;
      };
      const apiError: Partial<ApiError> =
        typeof body.error === "object" && body.error !== null ? body.error : {};
      return {
        error: {
          ...apiError,
          ...(body.existing_image !== undefined && { existing_image: body.existing_image }),
          code: typeof apiError.code === "string" ? apiError.code : "API_ERROR",
          message:
            typeof apiError.message === "string"
              ? apiError.message
              : `API request failed with status ${String(response.status)}`,
          status: response.status,
        },
      };
    }

    return { data: data as T };
  } catch (err: unknown) {
    if (err instanceof Error && err.name === "AbortError") {
      return {
        error: {
          code: "TIMEOUT",
          message: `Request timed out after ${String(ctx.timeoutMs / 1000)} seconds`,
          status: 0,
        },
      };
    }
    const message = err instanceof Error ? err.message : "Unknown error occurred";
    return {
      error: {
        code: "NETWORK_ERROR",
        message: `Failed to connect to img-src.io API: ${message}`,
        status: 0,
      },
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

// =============================================================================
// Type Definitions (matching api/openapi.json)
// =============================================================================

// GET /api/v1/images/:id response
interface MetadataResponse {
  id: string;
  metadata: {
    hash: string;
    original_filename: string;
    size: number;
    uploaded_at: string;
    mime_type: string;
    width?: number;
    height?: number;
    dominant_color?: string;
  };
  urls: {
    original: string;
    webp: string;
    avif: string;
    jpeg: string;
    png: string;
  };
  visibility: "public" | "private";
  _links: {
    self: string;
    delete: string;
  };
}

// GET /api/v1/images response item
interface ImageListItem {
  id: string;
  original_filename: string;
  sanitized_filename?: string;
  size: number;
  uploaded_at: string;
  url: string;
  cdn_url?: string;
  paths: string[];
  visibility: "public" | "private";
  active_signed_url?: {
    signed_url: string;
    expires_at: number;
  };
}

interface FolderItem {
  name: string;
  image_count: number;
}

interface ImageListResponse {
  images: ImageListItem[];
  folders: FolderItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  path_filter?: string;
}

// GET /api/v1/images/search response item
interface SearchResult {
  id: string;
  original_filename: string;
  sanitized_filename?: string;
  paths: string[];
  size: number;
  uploaded_at: string;
  url: string;
  cdn_url?: string;
  visibility: "public" | "private";
}

interface SearchResponse {
  results: SearchResult[];
  total: number;
  query: string;
}

// POST /api/v1/images response
interface UploadResponse {
  id: string;
  hash: string;
  url: string;
  paths: string[];
  is_new?: boolean;
  size: number;
  format: string;
  dimensions?: {
    width: number;
    height: number;
  };
  available_formats: {
    webp: string;
    avif: string;
    jpeg: string;
  };
  uploaded_at: string;
  visibility: "public" | "private";
  _links: {
    self: string;
    delete: string;
  };
}

// GET /api/v1/usage response
interface UsageResponse {
  plan: string;
  plan_name: string;
  plan_status: "active" | "cancelling" | "expired";
  subscription_ends_at: number | null;
  plan_limits: {
    max_uploads_per_month: number | null;
    max_storage_bytes: number | null;
    max_bandwidth_per_month: number | null;
    max_api_requests_per_month: number | null;
    max_transformations_per_month: number | null;
  };
  total_images: number;
  storage_used_bytes: number;
  storage_used_mb: number;
  storage_used_gb: number;
  current_period: {
    period: string;
    period_start: number;
    period_end: number;
    uploads: number;
    bandwidth_bytes: number;
    api_requests: number;
    transformations: number;
  };
  credits: {
    storage_bytes: number;
    api_requests: number;
    transformations: number;
  };
}

interface SettingsResponse {
  settings: {
    id: string;
    username: string;
    email?: string;
    plan: string;
    delivery_formats: string[];
    default_quality: number;
    default_fit_mode: string;
    default_max_width?: number;
    default_max_height?: number;
    theme: string;
    language: string;
    created_at: number;
    updated_at: number;
    total_uploads: number;
    storage_used_bytes: number;
  };
}

// DELETE /api/v1/images/:id response
interface DeleteResponse {
  success: boolean;
  message: string;
  deleted_paths?: string[];
  deleted_at: string;
}

// =============================================================================
// Zod Schemas for Tool Arguments
// =============================================================================

const UploadImageArgsSchema = z
  .object({
    file_path: z
      .string()
      .optional()
      .describe("PREFERRED: Absolute path to local image file (e.g., /Users/name/photo.png). Use this instead of base64 data."),
    url: z
      .url("Invalid URL format")
      .optional()
      .describe("URL of image to download and upload (for web images)"),
    data: z
      .string()
      .optional()
      .describe("Base64-encoded image data. AVOID: causes context length issues. Use file_path instead."),
    mimeType: z
      .string()
      .optional()
      .describe("MIME type (required only when using data, e.g., image/png)"),
    target_path: z
      .string()
      .optional()
      .describe("Optional: Folder path to store the image (e.g., 'photos/2024'). Filename is determined from source."),
  })
  .refine((d) => d.file_path ?? d.url ?? d.data, {
    message: "One of file_path, url, or data is required",
  })
  .refine((d) => !d.data || d.mimeType, {
    message: "mimeType is required when using data",
  });

const ListImagesArgsSchema = z.object({
  folder: z
    .string()
    .optional()
    .describe("Folder path to filter images (e.g., 'blog/2024'). Omit to list root level."),
  limit: z
    .number()
    .int()
    .min(1)
    .max(100)
    .optional()
    .describe("Max images to return (1-100, default: 50)"),
  offset: z
    .number()
    .int()
    .min(0)
    .optional()
    .describe("Number of images to skip for pagination (default: 0)"),
});

const SearchImagesArgsSchema = z.object({
  query: z
    .string()
    .min(1)
    .max(100)
    .describe("Text to find in original filenames, case-insensitive (1-100 chars)"),
  limit: z
    .number()
    .int()
    .min(1)
    .max(100)
    .optional()
    .describe("Max results to return, newest first (1-100, default: 20)"),
})
  // The search API has no offset. Strict, so a caller that passes one (as for
  // list_images) gets an error instead of the first page again.
  .strict();

const GetImageArgsSchema = z.object({
  id: z
    .string()
    .length(16)
    .describe("Image ID: the 16-character `id` returned by upload_image, list_images or search_images (e.g., 'abcdef1234567890')"),
});

const DeleteImageArgsSchema = z.object({
  id: z
    .string()
    .length(16)
    .describe("Image ID to delete: the 16-character `id` returned by upload_image, list_images or search_images. This permanently removes the image and all its paths."),
});

/** A number in [lo, hi]; out of range, the error states the rule as the CDN's 400 does. */
function cdnNumber(name: string, lo: number, hi: number, unit: string) {
  const rule = `${name} must be ${String(lo)}-${String(hi)}${unit}`;
  return z.number({ error: rule }).min(lo, rule).max(hi, rule);
}

function cdnInteger(name: string, lo: number, hi: number, unit: string) {
  const rule = `${name} must be an integer ${String(lo)}-${String(hi)}${unit}`;
  return z.number({ error: rule }).int(rule).min(lo, rule).max(hi, rule);
}

const ASPECT_RATIO_PATTERN = /^\d+:\d+$/;

/** Problem with a W:H ratio that matches ASPECT_RATIO_PATTERN, in the CDN's words, or null. */
function aspectRatioProblem(value: string): string | null {
  const [w, h] = value.split(":").map(Number);
  if (!(w > 0) || !(h > 0)) return "aspect_ratio values must be positive integers";
  const ratio = w / h;
  if (!Number.isFinite(ratio) || ratio < 1 / MAX_CDN_ASPECT_RATIO || ratio > MAX_CDN_ASPECT_RATIO) {
    return `aspect_ratio '${value}' is too extreme. Maximum ratio is ${String(MAX_CDN_ASPECT_RATIO)}:1`;
  }
  return null;
}

const GetCdnUrlArgsSchema = z.object({
  username: z
    .string()
    .min(1)
    .describe("img-src.io username (appears in CDN URL path)"),
  filepath: z
    .string()
    .min(1)
    .describe("Image path without extension (e.g., 'blog/photo' for blog/photo.webp)"),
  width: cdnInteger("width", 1, MAX_CDN_DIMENSION, " (pixels)")
    .optional()
    .describe(`w: resize width in pixels, 1-${String(MAX_CDN_DIMENSION)}. Alone, the height follows the aspect ratio.`),
  height: cdnInteger("height", 1, MAX_CDN_DIMENSION, " (pixels)")
    .optional()
    .describe(`h: resize height in pixels, 1-${String(MAX_CDN_DIMENSION)}. Alone, the width follows the aspect ratio.`),
  fit: z
    .enum(["cover", "contain", "fill", "scale-down"], { error: "fit must be one of cover, contain, fill, scale-down" })
    .optional()
    .describe("fit: how width and height apply. contain (default) fits inside, no padding; cover crops to fill, centered; fill stretches; scale-down shrinks only."),
  quality: cdnInteger("quality", 1, 100, "")
    .optional()
    .describe("q: output quality 1-100 (default 80)."),
  format: z
    .enum(["webp", "avif", "jpeg", "png", "jxl"], { error: "format must be one of webp, avif, jpeg, png, jxl" })
    .optional()
    .describe("Output format, set by the file extension (default webp). AVIF output is capped at 8 megapixels."),
  auto_format: z
    .boolean()
    .optional()
    .describe("auto=format: true lets the CDN choose the format from the browser's Accept header instead of the extension."),
  dpr: cdnNumber("dpr", 1, 3, "")
    .optional()
    .describe(`dpr: device pixel ratio 1-3, rounded to ${String(CDN_DPR_STEP)}. Multiplies width and height (max ${String(MAX_CDN_DIMENSION)}); no effect without them or a preset that sets them.`),
  aspect_ratio: z
    .string()
    .regex(ASPECT_RATIO_PATTERN, "aspect_ratio must be two positive integers as width:height, e.g. '16:9'")
    .superRefine((value, ctx) => {
      // The pattern already reported a malformed value; only a W:H can be judged here.
      if (!ASPECT_RATIO_PATTERN.test(value)) return;
      const problem = aspectRatioProblem(value);
      if (problem) ctx.addIssue({ code: "custom", message: problem });
    })
    .optional()
    .describe("ar: output aspect ratio as W:H integers, e.g. '16:9'. Alone it reshapes the full image (cover crops at gravity); with width or height it supplies the missing one; with both it is ignored."),
  gravity: z
    .enum(CDN_GRAVITY_VALUES, { error: `gravity must be one of ${CDN_GRAVITY_VALUES.join(", ")}` })
    .optional()
    .describe("gravity: the part an aspect_ratio crop keeps: center (default), north, south, east, west, ne, nw, se, sw. Only with aspect_ratio and without width and height."),
  blur: cdnNumber("blur", 0.3, 10, " (sigma)")
    .optional()
    .describe("blur: Gaussian blur sigma, 0.3-10."),
  sharpen: cdnNumber("sharpen", 0.1, 10, " (sigma)")
    .optional()
    .describe("sharpen: sharpening sigma, 0.1-10."),
  rotate: z
    .literal(CDN_ROTATE_VALUES, { error: "rotate must be 90, 180 or 270 (degrees clockwise)" })
    .optional()
    .describe("rotate: degrees clockwise, 90, 180 or 270."),
  flip: z
    .enum(["h", "v"], { error: "flip must be h (left-right) or v (top-bottom). Use rotate 180 to flip both ways" })
    .optional()
    .describe("flip: mirror the image, h (left-right) or v (top-bottom)."),
  grayscale: z
    .boolean()
    .optional()
    .describe("grayscale: true converts to grayscale."),
  brightness: cdnNumber("brightness", 0.5, 2, " (1 = unchanged)")
    .optional()
    .describe("brightness: 0.5-2, 1 = unchanged."),
  contrast: cdnNumber("contrast", 0.5, 2, " (1 = unchanged)")
    .optional()
    .describe("contrast: 0.5-2, 1 = unchanged."),
  saturation: cdnNumber("saturation", 0, 2, " (0 = grayscale, 1 = unchanged)")
    .optional()
    .describe("saturation: 0-2, 0 = grayscale, 1 = unchanged."),
  trim: z
    .boolean()
    .optional()
    .describe("trim: true removes a uniform border before resizing."),
  pad: cdnInteger("pad", 0, MAX_CDN_PAD, " (pixels)")
    .optional()
    .describe(`pad: border in pixels on every side, 0-${String(MAX_CDN_PAD)}, added last in the background color.`),
  background: z
    .string()
    .regex(/^#?[0-9a-fA-F]{6}$/, "background must be a 6-digit hex color, e.g. 'ffffff'")
    .optional()
    .describe("bg: background color for pad and an aspect_ratio contain, 6-digit hex such as 'ffffff' (default white); a leading # is dropped."),
  strip: z
    .boolean()
    .optional()
    .describe("strip: true removes EXIF, XMP and IPTC metadata."),
  lqip: z
    .boolean()
    .optional()
    .describe("lqip: true returns a tiny low-quality placeholder."),
  preset: z
    .string()
    .min(1, "preset must be a preset name, 1-50 characters")
    .max(50, "preset must be a preset name, 1-50 characters")
    .optional()
    .describe("p:name: apply a saved preset (Pro). Other parameters given here override the preset's values."),
})
  // Strict, so a name the tool does not take (`w`, `crop`, `blur_radius`) is an
  // error instead of being dropped from the URL without a word.
  .strict();


// =============================================================================
// Tool Handlers
// =============================================================================

async function handleUploadImage(ctx: Context, args: {
  file_path?: string;
  url?: string;
  data?: string;
  mimeType?: string;
  target_path?: string;
}): Promise<string> {
  // Sanitize target_path if provided
  const sanitizedTargetPath = args.target_path ? sanitizePath(args.target_path) : undefined;

  let imageBlob: Blob;
  let filename: string;

  if (args.file_path) {
    // Handle local file upload
    const pathCheck = isAllowedImagePath(args.file_path);
    if (!pathCheck.allowed) {
      return JSON.stringify({
        error: {
          code: "INVALID_FILE_TYPE",
          message: pathCheck.reason ?? "File type not allowed",
        },
      });
    }

    // Resolve to absolute path
    const absolutePath = resolve(args.file_path);

    // Check file exists and get size
    let fileStats;
    try {
      fileStats = await stat(absolutePath);
    } catch {
      return JSON.stringify({
        error: {
          code: "FILE_NOT_FOUND",
          message: `File not found: ${args.file_path}`,
        },
      });
    }

    if (!fileStats.isFile()) {
      return JSON.stringify({
        error: {
          code: "NOT_A_FILE",
          message: `Path is not a file: ${args.file_path}`,
        },
      });
    }

    // Check file size before reading
    if (fileStats.size > MAX_IMAGE_SIZE) {
      return JSON.stringify({
        error: {
          code: "IMAGE_TOO_LARGE",
          message: `Image size (${(fileStats.size / (1024 * 1024)).toFixed(2)} MB) exceeds 5 MB limit`,
        },
      });
    }

    // Read file as binary
    const fileBuffer = await readFile(absolutePath);
    const mimeType = getMimeTypeFromPath(absolutePath) ?? "application/octet-stream";
    imageBlob = new Blob([fileBuffer], { type: mimeType });

    filename = basename(absolutePath);
  } else if (args.data) {
    // Handle base64 data upload
    const binaryData = decodeBase64(args.data);
    if (!binaryData) {
      return JSON.stringify({
        error: {
          code: "INVALID_BASE64",
          message: "data is not valid base64. Pass the base64 string alone, without a data: URL prefix.",
        },
      });
    }
    imageBlob = new Blob([new Uint8Array(binaryData)], { type: args.mimeType ?? "application/octet-stream" });

    filename = `image.${extensionForMimeType(args.mimeType ?? "")}`;
  } else if (args.url) {
    // Fetch the image from the URL with timeout. safeGet refuses private and
    // reserved addresses, both as URL literals and as DNS results (SSRF).
    const controller = new AbortController();
    const timeoutId = setTimeout(() => {
      controller.abort();
    }, ctx.timeoutMs);
    const fetchOptions = { signal: controller.signal, maxBytes: MAX_IMAGE_SIZE, lookup: ctx.imageLookup };

    let imageResponse: SafeResponse;
    let fetchingRedirect = false;
    try {
      imageResponse = await safeGet(args.url, fetchOptions);

      // Handle redirects safely - the redirect target goes through the same guard
      if (imageResponse.status >= 300 && imageResponse.status < 400) {
        const location = imageResponse.location;
        if (!location) {
          return JSON.stringify({
            error: {
              code: "INVALID_REDIRECT",
              message: "Redirect response missing location header",
            },
          });
        }

        // Follow one redirect only
        fetchingRedirect = true;
        imageResponse = await safeGet(new URL(location, args.url).href, fetchOptions);

        if (imageResponse.status >= 300 && imageResponse.status < 400) {
          return JSON.stringify({
            error: {
              code: "TOO_MANY_REDIRECTS",
              message: "Too many redirects while fetching image",
            },
          });
        }
      }

      if (imageResponse.status < 200 || imageResponse.status >= 300) {
        return JSON.stringify({
          error: {
            code: "FETCH_FAILED",
            message: `Failed to fetch image from URL: ${String(imageResponse.status)} ${imageResponse.statusText}`,
          },
        });
      }
    } catch (err: unknown) {
      if (err instanceof BlockedUrlError) {
        return JSON.stringify({
          error: fetchingRedirect
            ? { code: "FORBIDDEN_REDIRECT", message: `Redirect target not allowed: ${err.message}` }
            : { code: "FORBIDDEN_URL", message: `URL not allowed: ${err.message}` },
        });
      }
      if (err instanceof ResponseTooLargeError) {
        return JSON.stringify({
          error: {
            code: "IMAGE_TOO_LARGE",
            message: `Image size (${(err.size / (1024 * 1024)).toFixed(2)} MB) exceeds 5 MB limit`,
          },
        });
      }
      if (err instanceof Error && err.name === "AbortError") {
        return JSON.stringify({
          error: {
            code: "TIMEOUT",
            message: `Image fetch timed out after ${String(ctx.timeoutMs / 1000)} seconds`,
          },
        });
      }
      const message = err instanceof Error ? err.message : "Unknown error";
      return JSON.stringify({
        error: {
          code: "FETCH_ERROR",
          message: `Failed to fetch image from URL: ${message}`,
        },
      });
    } finally {
      clearTimeout(timeoutId);
    }

    imageBlob = new Blob([new Uint8Array(imageResponse.body)], { type: imageResponse.contentType ?? "" });

    filename = new URL(args.url).pathname.split("/").filter(Boolean).pop() ?? "image";
  } else {
    return JSON.stringify({
      error: {
        code: "MISSING_INPUT",
        message: "One of file_path, url, or data is required",
      },
    });
  }

  // Check image size before upload
  if (imageBlob.size > MAX_IMAGE_SIZE) {
    return JSON.stringify({
      error: {
        code: "IMAGE_TOO_LARGE",
        message: `Image size (${(imageBlob.size / (1024 * 1024)).toFixed(2)} MB) exceeds 5 MB limit`,
      },
    });
  }

  // Create form data for upload
  const formData = new FormData();
  formData.append("file", imageBlob, filename);
  if (sanitizedTargetPath) {
    formData.append("target_path", sanitizedTargetPath);
  }

  const result = await apiRequest<UploadResponse>(ctx, "POST", "/api/v1/images", formData, true);

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  return JSON.stringify({
    success: true,
    image: result.data,
    message:
      result.data?.is_new === false
        ? "Image uploaded (deduplicated - identical content already existed)"
        : "Image uploaded successfully",
  });
}

async function handleListImages(ctx: Context, args: {
  folder?: string;
  limit?: number;
  offset?: number;
}): Promise<string> {
  const params = new URLSearchParams();
  // The API names the folder filter `path`.
  if (args.folder) params.set("path", args.folder);
  if (args.limit) params.set("limit", String(args.limit));
  if (args.offset) params.set("offset", String(args.offset));

  const queryString = params.toString();
  const path = `/api/v1/images${queryString ? `?${queryString}` : ""}`;

  const result = await apiRequest<ImageListResponse>(ctx, "GET", path);

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  return JSON.stringify({
    success: true,
    ...result.data,
  });
}

async function handleSearchImages(ctx: Context, args: {
  query: string;
  limit?: number;
}): Promise<string> {
  // The search endpoint has no offset; it returns the newest `limit` matches.
  const params = new URLSearchParams();
  params.set("q", args.query);
  if (args.limit) params.set("limit", String(args.limit));

  const result = await apiRequest<SearchResponse>(ctx, "GET", `/api/v1/images/search?${params.toString()}`);

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  return JSON.stringify({
    success: true,
    ...result.data,
  });
}

async function handleGetImage(ctx: Context, args: { id: string }): Promise<string> {
  const result = await apiRequest<MetadataResponse>(ctx, "GET", `/api/v1/images/${encodeURIComponent(args.id)}`);

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  const data = result.data;
  return JSON.stringify({
    success: true,
    id: data?.id,
    metadata: data?.metadata,
    urls: data?.urls,
    visibility: data?.visibility,
    _links: data?._links,
  });
}

async function handleDeleteImage(ctx: Context, args: { id: string }): Promise<string> {
  // Encode the ID: a raw "../../v1/account" (16 characters) would otherwise
  // resolve to DELETE /api/v1/account.
  const result = await apiRequest<DeleteResponse>(ctx, "DELETE", `/api/v1/images/${encodeURIComponent(args.id)}`);

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  return JSON.stringify({
    success: true,
    ...result.data,
    message: "Image deleted successfully",
  });
}

async function handleGetUsage(ctx: Context): Promise<string> {
  const result = await apiRequest<UsageResponse>(ctx, "GET", "/api/v1/usage");

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  const data = result.data;
  const limits = data?.plan_limits;
  const period = data?.current_period;

  const formatUsage = (used: number, limit: number | null, unit: string) => {
    if (limit === null) return `${used.toLocaleString()} ${unit} (unlimited)`;
    const percentage = ((used / limit) * 100).toFixed(1);
    return `${used.toLocaleString()} / ${limit.toLocaleString()} ${unit} (${percentage}%)`;
  };

  const formatBytes = (bytes: number): string => {
    if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${String(bytes)} bytes`;
  };

  return JSON.stringify({
    success: true,
    plan: data?.plan,
    plan_name: data?.plan_name,
    plan_status: data?.plan_status,
    current_period: {
      period: period?.period,
      start: period?.period_start,
      end: period?.period_end,
    },
    usage: {
      uploads: formatUsage(
        period?.uploads ?? 0,
        limits?.max_uploads_per_month ?? null,
        "uploads"
      ),
      storage: `${formatBytes(data?.storage_used_bytes ?? 0)} used` +
        (limits?.max_storage_bytes
          ? ` / ${formatBytes(limits.max_storage_bytes)} (${(((data?.storage_used_bytes ?? 0) / limits.max_storage_bytes) * 100).toFixed(1)}%)`
          : " (unlimited)"),
      bandwidth: formatUsage(
        period?.bandwidth_bytes ?? 0,
        limits?.max_bandwidth_per_month ?? null,
        `bytes (${formatBytes(period?.bandwidth_bytes ?? 0)})`
      ),
      api_requests: formatUsage(
        period?.api_requests ?? 0,
        limits?.max_api_requests_per_month ?? null,
        "requests"
      ),
      transformations: formatUsage(
        period?.transformations ?? 0,
        limits?.max_transformations_per_month ?? null,
        "transformations"
      ),
    },
    total_images: data?.total_images,
    credits: data?.credits,
  });
}

async function handleGetSettings(ctx: Context): Promise<string> {
  const result = await apiRequest<SettingsResponse>(ctx, "GET", "/api/v1/settings");

  if (result.error) {
    return JSON.stringify({ error: result.error });
  }

  return JSON.stringify({
    success: true,
    settings: result.data?.settings,
  });
}

type GetCdnUrlArgs = z.infer<typeof GetCdnUrlArgsSchema>;

/**
 * Message for the one cross-parameter rule the CDN enforces: gravity steers
 * only the crop an aspect_ratio makes without width or height, and anywhere
 * else the CDN answers 400.
 */
const GRAVITY_WITHOUT_EFFECT =
  "gravity only applies together with aspect_ratio and without width or height: it picks the part " +
  "an aspect_ratio crop keeps. Set aspect_ratio (e.g. '1:1') and leave width and height out, or leave gravity out.";

function handleGetCdnUrl(args: GetCdnUrlArgs): string {
  // Sanitize inputs
  const sanitizedFilepath = sanitizePath(args.filepath);
  const sanitizedUsername = args.username.replace(/[^a-zA-Z0-9_-]/g, "");

  // Validate username is not empty after sanitization
  if (!sanitizedUsername) {
    return JSON.stringify({
      error: {
        code: "INVALID_USERNAME",
        message: "Username is empty after sanitization",
      },
    });
  }

  if (args.gravity !== undefined &&
      (args.aspect_ratio === undefined || args.width !== undefined || args.height !== undefined)) {
    return JSON.stringify({ error: { code: "INVALID_GRAVITY", message: GRAVITY_WITHOUT_EFFECT } });
  }

  // Build the CDN URL with transformation parameters. Only a dot in the last
  // path segment can start an extension (photos/v1.2/beach has none), and only
  // the last one is replaced (archive.tar.gz -> archive.tar).
  const lastDotIndex = sanitizedFilepath.lastIndexOf(".");
  const lastSlashIndex = sanitizedFilepath.lastIndexOf("/");
  const basePath =
    lastDotIndex > lastSlashIndex + 1 ? sanitizedFilepath.slice(0, lastDotIndex) : sanitizedFilepath;
  const extension = args.format ?? "webp";

  // The CDN rounds dpr the same way; rounding here keeps the URL canonical.
  const dpr = args.dpr === undefined ? undefined : Math.round(args.dpr / CDN_DPR_STEP) * CDN_DPR_STEP;
  const background = args.background?.replace(/^#/, "").toLowerCase();
  const on = (flag: boolean | undefined) => (flag === true ? true : undefined);

  // Each value the URL carries, under the tool's name and the CDN's query
  // name. A false flag is the CDN's default, so it is left out of both.
  const carried: [field: string, query: string, value: string | number | boolean | undefined][] = [
    ["width", "w", args.width],
    ["height", "h", args.height],
    ["fit", "fit", args.fit],
    ["quality", "q", args.quality],
    ["dpr", "dpr", dpr],
    ["aspect_ratio", "ar", args.aspect_ratio],
    ["gravity", "gravity", args.gravity],
    ["blur", "blur", args.blur],
    ["sharpen", "sharpen", args.sharpen],
    ["rotate", "rotate", args.rotate],
    ["flip", "flip", args.flip],
    ["grayscale", "grayscale", on(args.grayscale)],
    ["brightness", "brightness", args.brightness],
    ["contrast", "contrast", args.contrast],
    ["saturation", "saturation", args.saturation],
    ["trim", "trim", on(args.trim)],
    ["pad", "pad", args.pad],
    ["background", "bg", background],
    ["strip", "strip", on(args.strip)],
    ["lqip", "lqip", on(args.lqip)],
    ["auto_format", "auto", args.auto_format ? "format" : undefined],
  ];

  // Written by hand, not with URLSearchParams, so `:` stays readable
  // (`ar=16:9`, `?p:thumbnail`); a query may carry it unencoded.
  const encode = (text: string) => encodeURIComponent(text).replace(/%3A/gi, ":");
  const pairs: string[] = [];
  const reported: Record<string, string | number | boolean> = {};
  for (const [field, query, value] of carried) {
    if (value === undefined) continue;
    pairs.push(`${query}=${encode(String(value))}`);
    reported[field] = field === "auto_format" ? true : value;
  }

  // A preset is the bare key `p:name`. The CDN takes the first `p:` key, so it goes first.
  const query = [...(args.preset !== undefined ? [`p:${encode(args.preset)}`] : []), ...pairs].join("&");
  const url = `https://img-src.io/i/${sanitizedUsername}/${basePath}.${extension}${query ? `?${query}` : ""}`;

  // Report only what the URL carries. Defaults filled in here would claim a
  // fit or quality the URL never asked for.
  return JSON.stringify({
    success: true,
    url,
    parameters: {
      username: sanitizedUsername,
      filepath: sanitizedFilepath,
      ...(args.preset !== undefined && { preset: args.preset }),
      ...reported,
      format: extension,
    },
  });
}

// =============================================================================
// Server Setup
// =============================================================================

/**
 * Helper to wrap tool handler result as CallToolResult
 */
function wrapToolResult(result: string): { content: { type: "text"; text: string }[]; isError?: boolean } {
  const parsedResult = JSON.parse(result) as { error?: unknown };
  const hasError = "error" in parsedResult;

  return {
    content: [{ type: "text", text: result }],
    ...(hasError && { isError: true }),
  };
}

export function createServer(options: ServerOptions): McpServer {
  const ctx: Context = {
    apiUrl: options.apiUrl,
    apiKey: options.apiKey,
    timeoutMs: options.timeoutMs ?? API_TIMEOUT_MS,
    imageLookup: options.imageLookup,
  };

  const server = new McpServer(
    {
      name: "img-src-mcp",
      version: PACKAGE_VERSION,
    },
    {
      capabilities: {
        tools: {},
        resources: {},
        prompts: {},
      },
    }
  );

  // =============================================================================
  // Tool Registrations
  // =============================================================================

  server.registerTool(
    "upload_image",
    {
      description:
        "Upload an image to img-src.io. " +
        "IMPORTANT: Always prefer 'file_path' (absolute path like /Users/name/image.png) over base64 'data' to avoid context length limits. " +
        "Use 'url' for web images. Only use 'data' as last resort for small images. " +
        "Supports JPEG, PNG, WebP, GIF, AVIF, HEIC, and more. Max 5MB. " +
        "Returns CDN URLs for the uploaded image.",
      inputSchema: UploadImageArgsSchema,
    },
    async (args) => wrapToolResult(await handleUploadImage(ctx, args))
  );

  server.registerTool(
    "list_images",
    {
      description:
        "List images in your img-src.io account. " +
        "Supports pagination and folder browsing. " +
        "Returns images and subfolders in the specified path.",
      inputSchema: ListImagesArgsSchema,
    },
    async (args) => wrapToolResult(await handleListImages(ctx, args))
  );

  server.registerTool(
    "search_images",
    {
      description:
        "Search your images by original filename (case-insensitive substring match). " +
        "Returns the newest matches with their paths and CDN URLs. " +
        "There is no pagination: raise limit (up to 100) or narrow the query to see more.",
      inputSchema: SearchImagesArgsSchema,
    },
    async (args) => wrapToolResult(await handleSearchImages(ctx, args))
  );

  server.registerTool(
    "get_image",
    {
      description:
        "Get detailed metadata for a specific image by its ID. " +
        "Returns full image information including dimensions, format, " +
        "all associated paths, and CDN URLs.",
      inputSchema: GetImageArgsSchema,
    },
    async (args) => wrapToolResult(await handleGetImage(ctx, args))
  );

  server.registerTool(
    "delete_image",
    {
      description:
        "Delete an image by its ID. " +
        "This permanently removes the image and all its paths from your account. " +
        "The image will no longer be accessible via CDN URLs.",
      inputSchema: DeleteImageArgsSchema,
    },
    async (args) => wrapToolResult(await handleDeleteImage(ctx, args))
  );

  server.registerTool(
    "get_usage",
    {
      description:
        "Get current usage statistics for your img-src.io account. " +
        "Shows uploads, storage, bandwidth, and API request usage " +
        "against your plan limits.",
    },
    async () => wrapToolResult(await handleGetUsage(ctx))
  );

  server.registerTool(
    "get_settings",
    {
      description:
        "Get your img-src.io account settings. " +
        "Returns username, plan, default image settings, " +
        "and account statistics.",
    },
    async () => wrapToolResult(await handleGetSettings(ctx))
  );

  server.registerTool(
    "get_cdn_url",
    {
      description:
        "Generate an img-src CDN URL for an image with optional transformations. " +
        "Takes every transformation the CDN supports, under readable names, and writes them as the CDN's " +
        "query names (width -> w, aspect_ratio -> ar, background -> bg, preset -> p:name). " +
        "fit defaults to contain, which keeps the aspect ratio and adds no padding; use fit=cover for an exact crop. " +
        "The CDN applies operations in a fixed order: EXIF orientation, lqip, trim, aspect_ratio, resize, " +
        "rotate, flip, grayscale, brightness, contrast, saturation, blur, sharpen, pad. " +
        "Values outside the stated ranges are refused here with the rule; the CDN itself answers a bad value " +
        "in a URL with 400 and a hint such as 'blur must be 0.3-10 (sigma). Try blur=10.'",
      inputSchema: GetCdnUrlArgsSchema,
    },
    (args) => wrapToolResult(handleGetCdnUrl(args))
  );

  // =============================================================================
  // Resource Registration
  // =============================================================================

  server.registerResource(
    "images",
    new ResourceTemplate("imgsrc://images/{imageId}", {
      list: async () => {
        const result = await apiRequest<ImageListResponse>(ctx, "GET", "/api/v1/images?limit=100");
        if (result.error) {
          return { resources: [] };
        }

        return {
          resources: result.data!.images.map((img) => ({
            uri: `imgsrc://images/${img.id}`,
            name: img.original_filename,
            mimeType: "image/*",
            description: `Image: ${img.paths.join(", ")}`,
          })),
        };
      },
    }),
    {
      description: "Image resources from your img-src.io account",
      mimeType: "application/json",
    },
    async (uri, variables) => {
      // Same rule as get_image: an image ID is 16 characters. Anything else
      // cannot be an image, so it is not sent to the API.
      const imageId = variables.imageId;
      if (typeof imageId !== "string" || imageId.length !== 16) {
        return { contents: [] };
      }
      const result = await apiRequest<MetadataResponse>(ctx, "GET", `/api/v1/images/${encodeURIComponent(imageId)}`);

      if (result.error) {
        return { contents: [] };
      }

      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(result.data, null, 2),
          },
        ],
      };
    }
  );

  // =============================================================================
  // Prompt Registrations
  // =============================================================================

  server.registerPrompt(
    "upload-and-share",
    {
      description: "Upload an image and get shareable CDN URLs",
      argsSchema: {
        imageUrl: z.string().describe("URL of image to upload"),
        width: z.string().optional().describe("Resize width (optional)"),
      },
    },
    (args) => ({
      messages: [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Upload this image: ${args.imageUrl}${args.width ? ` and resize to ${args.width}px width` : ""}. Then give me the CDN URL.`,
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "check-usage",
    {
      description: "Check account usage and storage status",
    },
    () => ({
      messages: [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: "Check my img-src.io usage stats and let me know if I'm close to any limits.",
          },
        },
      ],
    })
  );

  server.registerPrompt(
    "find-images",
    {
      description: "Search for images by keyword",
      argsSchema: {
        query: z.string().describe("Search keyword"),
      },
    },
    (args) => ({
      messages: [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Find all my images matching "${args.query}" and show me the results.`,
          },
        },
      ],
    })
  );

  return server;
}
