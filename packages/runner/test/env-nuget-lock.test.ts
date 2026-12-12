import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { computeNugetContentHashHex, computeNugetFileContentHashHex, nugetFlatContainerUrl, parseNugetPackageLock } from "../src/env-nuget-lock.js";

function buildMinimalZip(entries: Array<{ name: string; data: Uint8Array }>): Uint8Array {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const dataBuf = Buffer.from(entry.data);
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt32LE(0, 14);
    localHeader.writeUInt32LE(dataBuf.length, 18);
    localHeader.writeUInt32LE(dataBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localParts.push(localHeader, nameBuf, dataBuf);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt32LE(0, 16);
    centralHeader.writeUInt32LE(dataBuf.length, 20);
    centralHeader.writeUInt32LE(dataBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt32LE(offset, 42);
    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + dataBuf.length;
  }
  const cdBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...localParts, cdBuffer, eocd]));
}

describe("Stage 15b NuGet lockfile & signed .nupkg contentHash verification", () => {
  it("builds deterministic api.nuget.org v3-flatcontainer URLs", () => {
    expect(nugetFlatContainerUrl("Newtonsoft.Json", "13.0.3")).toBe(
      "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
    );
  });

  it("parses NuGet packages.lock.json v1/v2 and verifies direct csproj PackageReference closure", () => {
    const hashBytes = Buffer.alloc(64, 0xab);
    const contentHash = hashBytes.toString("base64");
    const lockText = JSON.stringify({
      version: 1,
      dependencies: {
        "net8.0": {
          "Newtonsoft.Json": {
            type: "Direct",
            requested: "[13.0.3, )",
            resolved: "13.0.3",
            contentHash,
          },
        },
      },
    });
    const csproj = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>';
    const parsed = parseNugetPackageLock(lockText, csproj);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.packages).toEqual([
      {
        name: "Newtonsoft.Json",
        version: "13.0.3",
        url: "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
        sha512: hashBytes.toString("hex"),
      },
    ]);

    const missingRefCsproj = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Serilog" Version="4.0.0" /></ItemGroup></Project>';
    const failed = parseNugetPackageLock(lockText, missingRefCsproj);
    expect(failed.ok).toBe(false);
    if (!failed.ok) expect(failed.reasons.join(" ")).toContain("Serilog");
  });

  it("computes NuGet contentHash for both unsigned and signed (.signature.p7s) .nupkg archives", () => {
    const unsignedZip = buildMinimalZip([
      { name: "package.nuspec", data: Buffer.from("<package/>", "utf8") },
      { name: "lib/net8.0/Demo.dll", data: Buffer.from([1, 2, 3, 4]) },
    ]);
    const expectedUnsignedHex = createHash("sha512").update(unsignedZip).digest("hex");
    expect(computeNugetContentHashHex(unsignedZip)).toBe(expectedUnsignedHex);

    const signedZip = buildMinimalZip([
      { name: "package.nuspec", data: Buffer.from("<package/>", "utf8") },
      { name: "lib/net8.0/Demo.dll", data: Buffer.from([1, 2, 3, 4]) },
      { name: ".signature.p7s", data: Buffer.from("pkcs7-signature-bytes", "utf8") },
    ]);
    expect(computeNugetContentHashHex(signedZip)).toBe(expectedUnsignedHex);
    const directory = mkdtempSync(join(tmpdir(), "cdas-nuget-hash-"));
    try {
      const path = join(directory, "signed.nupkg");
      writeFileSync(path, signedZip);
      expect(computeNugetFileContentHashHex(path)).toBe(expectedUnsignedHex);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
