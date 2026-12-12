/**
 * npm `workspaces` rules shared by the lock-coverage check (sensors) and the environment resolver (runner), so both agree on which
 * folders belong to a workspace root. Pure text rules: nothing is read from disk and nothing is run.
 */

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * npm `workspaces` (array, or { packages: [...] }) matched against a relative directory. Supports literal segments, `*` (one
 * segment), `**` (any number of segments), a leading `./`, and `!` exclusions applied in order. Anything else is UNSUPPORTED.
 */
export function npmWorkspaceMatch(workspaces: unknown, rel: string): { ok: true; member: boolean } | { ok: false; reason: string } {
  if (typeof rel !== "string") return { ok: false, reason: "the directory to test must be a string" };
  const list = Array.isArray(workspaces) ? workspaces
    : isRecord(workspaces) && Array.isArray(workspaces["packages"]) ? (workspaces["packages"] as unknown[])
    : workspaces === undefined ? [] : null;
  if (list === null) return { ok: false, reason: "`workspaces` is neither an array nor { packages: [...] }" };
  let member = false;
  for (const raw of list) {
    if (typeof raw !== "string") return { ok: false, reason: `workspace pattern ${JSON.stringify(raw)} is not a string` };
    const neg = raw.startsWith("!");
    const pat = (neg ? raw.slice(1) : raw).replace(/^\.\//, "").replace(/\/+$/, "");
    if (pat === "" || /[?[\]{}()+@!\\]/.test(pat)) return { ok: false, reason: `workspace pattern '${raw}' uses glob syntax CDAS does not evaluate` };
    if (globSegments(pat.split("/"), rel === "" ? [] : rel.split("/"))) member = !neg;
  }
  return { ok: true, member };
}

function globSegments(p: string[], s: string[]): boolean {
  if (p.length === 0) return s.length === 0;
  const [h, ...t] = p;
  if (h === "**") return globSegments(t, s) || (s.length > 0 && !s[0]!.startsWith(".") && globSegments(p, s.slice(1)));
  if (s.length === 0) return false;
  if (h!.includes("*")) {
    if (s[0]!.startsWith(".")) return false; // npm/minimatch: `*` does not match dot-directories
    const re = new RegExp(`^${h!.split("*").map((x) => x.replace(/[.^$|]/g, "\\$&")).join("[^/]*")}$`);
    return re.test(s[0]!) && globSegments(t, s.slice(1));
  }
  return h === s[0] && globSegments(t, s.slice(1));
}
