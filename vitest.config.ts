import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // Every unlock is a 600,000-iteration PBKDF2 and the CLI tests start
    // processes: the 5 s default is too tight for slow CI runners.
    testTimeout: 60_000,
    hookTimeout: 120_000,
  },
});
