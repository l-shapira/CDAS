import tseslint from "typescript-eslint";

// Determinism ban (doc §54.3): no wall-clock or randomness in decision code.
// The only allowed sources are the injected Clock and the seeded RNG in @cdas/core.
const banned = [
  { object: "Math", property: "random", message: "Use the seeded RNG (createRng)." },
  { object: "Date", property: "now", message: "Use the injected Clock." },
  { object: "performance", property: "now", message: "Use the injected Clock." },
  { object: "crypto", property: "randomUUID", message: "Use the seeded RNG." },
  { object: "crypto", property: "randomBytes", message: "Use the seeded RNG." },
];

export default tseslint.config(
  { ignores: ["**/dist/**", "node_modules/**", "temp/**", "archive.ignore/**", "fixtures/**"] },
  ...tseslint.configs.recommended,
  {
    // `_`-named values and fields dropped with `...rest` are deliberate (e.g. timestamps stripped before a deterministic hash).
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_", ignoreRestSiblings: true }],
    },
  },
  {
    files: ["packages/*/src/**/*.ts"],
    rules: {
      "no-restricted-properties": ["error", ...banned],
      "no-restricted-syntax": [
        "error",
        { selector: "NewExpression[callee.name='Date'][arguments.length=0]", message: "Use the injected Clock." },
      ],
    },
  },
  {
    // Error checking / correction / logging guard (user directive 2026-11-05): raw process, network and file-move calls hide the
    // reason a step failed. Use checkedSpawnSync, fetchWithRetry and the guarded* helpers from @cdas/core, which check the inputs,
    // correct what can safely be corrected, log it, and explain a final failure in words. "warn" so the remaining raw sites
    // (listed in docs/TASKS-LIVE.md Task 10h) show up without stopping the build; a new raw call is flagged in review.
    files: ["packages/*/src/**/*.ts"],
    ignores: ["packages/core/src/spawn-safety.ts", "packages/core/src/io-safety.ts"],
    rules: {
      "no-restricted-globals": ["warn", { name: "fetch", message: "Use fetchWithRetry from @cdas/core (time limit, retry, plain-words failure, log)." }],
      "no-restricted-imports": ["warn", {
        paths: [
          { name: "node:child_process", importNames: ["spawnSync", "execFileSync", "execSync"], message: "Use checkedSpawnSync from @cdas/core." },
          { name: "node:fs", importNames: ["renameSync", "copyFileSync", "cpSync"], message: "Use guardedRename / guardedCopyFile / guardedCopyDir from @cdas/core." },
        ],
      }],
    },
  },
  {
    // The single sanctioned wall-clock adapter.
    files: ["packages/core/src/clock.ts"],
    rules: { "no-restricted-properties": "off", "no-restricted-syntax": "off" },
  },
);
