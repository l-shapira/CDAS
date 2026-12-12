import { readFileSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import { defaultLogger, registerSecret } from "@cdas/core";

/**
 * Resolution order: NVD_API_KEY, the explicitly named NVD_ENV_FILE, a caller-provided key (for an interactive answer),
 * then no key. Never discover a key file from the working directory or installation directory.
 */
export interface NvdKey { readonly key: string | undefined; readonly source: "environment" | "nvd.env" | "provided" | "none"; readonly file: string | null; readonly problem: string | null }

const MAX_BYTES = 4096;

/** Logs only the file path and the system error code (for example EACCES), never an error message or any file text, so the key cannot reach a log. */
function logNvdProblem(event: string, err: unknown, context: Record<string, unknown> = {}): void {
  const code = typeof (err as { code?: unknown } | null)?.code === "string" ? String((err as { code: string }).code).slice(0, 40) : "UNKNOWN";
  defaultLogger.event(event, { ...context, error_code: code }, "WARN");
}

export function resolveNvdKey(explicit?: string, env: NodeJS.ProcessEnv = process.env): NvdKey {
  const clean = (v: unknown): string | undefined => (typeof v === "string" && v.trim() !== "" && !/[\r\n\0]/.test(v.trim()) ? v.trim() : undefined);
  const v = clean(env["NVD_API_KEY"]);
  if (v !== undefined) { registerSecret(v); return { key: v, source: "environment", file: null, problem: null }; }
  let problem: string | null = null;
  const configuredFile = typeof env["NVD_ENV_FILE"] === "string" ? env["NVD_ENV_FILE"].trim() : "";
  if (configuredFile !== "") {
    const f = configuredFile;
    if (!isAbsolute(f)) problem = "NVD_ENV_FILE must be an absolute path";
    else {
      try {
        const st = statSync(f);
        if (!st.isFile() || st.size === 0 || st.size > MAX_BYTES) problem = `${f} is not a small regular file (${st.size} bytes)`;
        else {
          for (const line of readFileSync(f, "utf8").split(/\r?\n/)) {
            const m = /^\s*(?:export\s+)?NVD_API_KEY\s*=\s*(.*?)\s*$/.exec(line);
            if (m === null) continue;
            const k = clean((m[1] ?? "").replace(/^(['"])(.*)\1$/, "$2"));
            if (k !== undefined) { registerSecret(k); return { key: k, source: "nvd.env", file: f, problem: null }; }
            problem ??= `${f} has an empty or malformed NVD_API_KEY line`;
          }
          problem ??= `${f} has no NVD_API_KEY line`;
        }
      } catch (err) {
        logNvdProblem("nvd_key.file_unreadable", err, { file: f });
        const code = typeof (err as { code?: unknown } | null)?.code === "string" ? String((err as { code: string }).code) : "UNKNOWN";
        problem = `${f} could not be read (${code})`;
      }
    }
  }
  const supplied = clean(explicit);
  if (supplied !== undefined) { registerSecret(supplied); return { key: supplied, source: "provided", file: null, problem: null }; }
  return { key: undefined, source: "none", file: null, problem };
}
