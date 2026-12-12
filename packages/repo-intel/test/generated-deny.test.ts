import { describe, expect, it } from "vitest";
import { runInventory, CDAS_GENERATED_DENY } from "../src/index.js";
import { repoOf } from "./fixtures.js";

/** Files CDAS wrote itself (old sandbox copies, caches) must not be inventoried as part of the reviewed project. */
describe("CDAS-generated folders are not part of the reviewed project", () => {
  const generated = {
    "temp/sandbox/adversary-1-abc/package-lock.json": "{\"lockfileVersion\":3,\"packages\":{}}",
    "temp/sandbox/adversary-1-abc/src/app.js": "module.exports = 1;\n",
    "temp/cache/report-runs/x/cdas_get_context.json": "{}",
    "temp/environments/abc/Dockerfile": "FROM scratch\n",
    "web/.playwright/package/lib/server/x.js": "module.exports = 2;\n",
    "temp/notes/own-source.js": "module.exports = 3; // the project's own temp/ folder is reviewed\n",
  };

  it("denies the named generated folders but keeps the project's own temp/ source", () => {
    const { binding } = runInventory(repoOf("node-express", generated));
    const files = binding.files.map((f) => f.path);
    for (const p of Object.keys(generated)) {
      if (p === "temp/notes/own-source.js") expect(files).toContain(p);
      else expect(files, p).not.toContain(p);
    }
  });

  it("lists every generated folder as a directory pattern", () => {
    expect(CDAS_GENERATED_DENY.length).toBeGreaterThan(0);
    for (const d of CDAS_GENERATED_DENY) expect(d.endsWith("/")).toBe(true);
  });
});
