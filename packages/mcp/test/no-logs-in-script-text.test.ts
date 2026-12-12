import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// Some source files hold JavaScript as text that runs elsewhere (the sandbox, a build step). `logSwallowed` does not exist there,
// so a call inside such text would throw a ReferenceError the first time the catch ran.
const ts = createRequire(import.meta.url)("typescript") as typeof import("typescript");
const PACKAGES = new URL("../../", import.meta.url);

function sourceFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p); else if (p.endsWith(".ts")) out.push(p);
    }
  };
  for (const pkg of readdirSync(PACKAGES, { withFileTypes: true })) if (pkg.isDirectory()) { try { walk(join(PACKAGES.pathname.replace(/^\/([A-Za-z]:)/, "$1"), pkg.name, "src")); } catch { /* a package with no src folder has nothing to scan */ } }
  return out;
}

describe("logging calls stay out of script text", () => {
  it("no logSwallowed or logEvent call sits inside a string or template literal", () => {
    const bad: string[] = [];
    const files = sourceFiles();
    expect(files.length).toBeGreaterThan(50);
    for (const f of files) {
      const text = readFileSync(f, "utf8");
      if (!/logSwallowed|logEvent/.test(text)) continue;
      const sf = ts.createSourceFile(f, text, ts.ScriptTarget.Latest, true);
      const visit = (n: import("typescript").Node): void => {
        if (ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n) || ts.isStringLiteral(n)) {
          if (/\b(logSwallowed|logEvent)\(/.test(n.getText(sf))) bad.push(`${f}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
    expect(bad).toEqual([]);
  });
});
