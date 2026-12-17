import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Only the TypeScript sources. `pnpm build` also writes compiled copies to
    // dist/, which vitest would otherwise run a second time.
    include: ["src/**/*.test.ts"],
  },
});
