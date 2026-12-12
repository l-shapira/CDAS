import { DOTNET_SDK_IMAGES, DOTNET_WINDOWS_SDK_IMAGES } from "./dotnet-images.js";
import { NODE_IMAGES } from "./node-images.js";

/**
 * The documented CDAS environment default policy (Stage 15, user decision D2 2026-10-23; docs/handoff/stage-15-plan.md).
 *
 * Resolution precedence is explicit pin → compatible project constraint → this policy (env-resolve.ts). A default is used only
 * when it satisfies every project constraint; otherwise the component is NEEDS_SPECIFICATION, never a different version. Every
 * version below was read from its publisher on 2026-10-23 (evidence files in E:\code-review\temp\stage15\evidence, sha256 noted).
 * Changing a default is a reviewed CDAS code change and a new policy_version: it changes every recipe hash that used it.
 *
 * There is deliberately NO default C++ standard: a project that does not declare one is
 * NEEDS_SPECIFICATION (D2). With no Python pin, CDAS selects the latest compatible approved pinned runtime (python-runtime.ts).
 */

export const ENV_DEFAULTS_SCHEMA = "cdas.env_defaults.v1";
export const ENV_DEFAULTS_POLICY_VERSION = 5;

export interface PinnedArtifact { url: string; algorithm: "sha256" | "sha512"; digest: string }

export interface DotnetSdkDefault {
  /** SDK release line (`major.minor`) represented by this pinned policy entry. */
  line: string;
  sdk: string;
  runtime: string;
  /** Publisher's end-of-support date (data only; resolution never compares it with the clock, so it stays deterministic). */
  support_ends: string;
  artifacts: { "linux-x64": PinnedArtifact; "win-x64": PinnedArtifact };
  /** Optional current Linux runtime overlay for target frameworks older than the selected SDK line. */
  runtime_artifact?: PinnedArtifact;
  runtime_artifact_version?: string;
  image?: (typeof DOTNET_SDK_IMAGES)[keyof typeof DOTNET_SDK_IMAGES];
  windows_image?: (typeof DOTNET_WINDOWS_SDK_IMAGES)[keyof typeof DOTNET_WINDOWS_SDK_IMAGES];
  evidence: string;
}

export const ENV_DEFAULTS = {
  schema: ENV_DEFAULTS_SCHEMA,
  policy_version: ENV_DEFAULTS_POLICY_VERSION,
  decided: "user decision D2, 2026-10-23",
  gcc: {
    major: 14,
    version: "14.4.0",
    /**
     * `-std=` values GCC 14 accepts. Accepting the flag is not full language support (GCC documents C++20/23 support as
     * incomplete/experimental in 14); whether the project actually compiles is established only by building it (Stage 15d).
     */
    cxx_std_flags: [98, 11, 14, 17, 20, 23] as readonly number[],
    evidence: "Docker Hub library/gcc tag 14.4.0-trixie looked up 2026-10-28; GCC 14.4.0 confirmed by docker run",
  },
  make: {
    version: "4.4.1",
    evidence: "Docker Hub library/gcc tag 14.4.0-trixie ships GNU Make 4.4.1; confirmed by docker run make --version",
  },
  clang: {
    version: "19.1.7",
    id: "clang-19.1.7-linux-x86_64",
    url: "https://github.com/llvm/llvm-project/releases/download/llvmorg-19.1.7/LLVM-19.1.7-Linux-X64.tar.xz",
    algorithm: "sha256" as const,
    digest: "4a5ec53951a584ed36f80240f6fbf8fdd46b4cf6c7ee87cc2d5018dc37caf679",
    destination: "/opt/clang",
    evidence: "LLVM 19.1.7 release archive LLVM-19.1.7-Linux-X64.tar.xz from llvmorg-19.1.7; sha256 confirmed against official attestation LLVM-19.1.7-Linux-X64.tar.xz.jsonl",
  },
  cmake: {
    version: "3.31.12",
    artifacts: {
      "linux-x86_64": { url: "https://github.com/Kitware/CMake/releases/download/v3.31.12/cmake-3.31.12-linux-x86_64.tar.gz", algorithm: "sha256", digest: "0dc2e9a6860f06bf10bd8fadc03e35d9eeb4df46e33763a7e480e987758f385c" },
      "windows-x86_64": { url: "https://github.com/Kitware/CMake/releases/download/v3.31.12/cmake-3.31.12-windows-x86_64.zip", algorithm: "sha256", digest: "0c4baa40f28b3f8225eb3fdf6946c987b4fe901403b4eaf2fbbd9378100aaa0c" },
    } satisfies Record<string, PinnedArtifact>,
    evidence: "Kitware cmake-3.31.12-SHA-256.txt (sha256 159eb3b123ba8c8403a154c9d3389432276bf3bd21b274f0396fe17a6a7a7d9d); latest 3.31.x per GitHub releases fetched 2026-10-23",
  },
  dotnet_sdk: [
    {
      line: "10.0", sdk: "10.0.402", runtime: "10.0.13", support_ends: "2028-11-14",
      image: DOTNET_SDK_IMAGES["10.0.402"],
      windows_image: DOTNET_WINDOWS_SDK_IMAGES["10.0.402"],
      artifacts: {
        "linux-x64": { url: "https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.402/dotnet-sdk-10.0.402-linux-x64.tar.gz", algorithm: "sha512", digest: "1904a98dda2db34ba78ba3c4fb1b224455329af91c341d83547843c1839e112b04ae699ee92fa2449a8f62249196a938723078c0c60b9f65c88539d5687729c2" },
        "win-x64": { url: "https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.402/dotnet-sdk-10.0.402-win-x64.zip", algorithm: "sha512", digest: "ae4fd528cb7e9f6af6aaf7de36715a69f761f183744f1bb3025d19f5a92447090ec561410e46266c1d10a63781ed6f3de771760bc76c876d87daabc367b898cd" },
      },
      evidence: "Microsoft dotnetcli release-metadata/10.0/releases.json fetched 2026-10-23: latest-sdk 10.0.402, runtime 10.0.13; official support policy lists .NET 10 active LTS through 2028-11-14; raw metadata SHA-256 8ba714cf0020d35ff4a3cb163376df2f4ccaf8e6e1d7021fcb1bd7dd628299d2",
    },
    {
      line: "8.0", sdk: "8.0.426", runtime: "8.0.32", support_ends: "2026-11-10",
      image: DOTNET_SDK_IMAGES["8.0.426"],
      windows_image: DOTNET_WINDOWS_SDK_IMAGES["8.0.426"],
      artifacts: {
        "linux-x64": { url: "https://builds.dotnet.microsoft.com/dotnet/Sdk/8.0.426/dotnet-sdk-8.0.426-linux-x64.tar.gz", algorithm: "sha512", digest: "8141d01bdc53f604aed3bb661b604707a64209f8a947cd81bf95b4f518951593d77864069191f54ea5e84362a409da6b0f69074bf893b283d7e0cf93e2bf20a8" },
        "win-x64": { url: "https://builds.dotnet.microsoft.com/dotnet/Sdk/8.0.426/dotnet-sdk-8.0.426-win-x64.zip", algorithm: "sha512", digest: "10261657109f1c62126f106a9ac966739b025b5f6b4a9f88ab7c6e73cacce9aec771895daa3267b8da933a83c32ee91bf458dc6704e1ddcd9bcf0d5edd036abb" },
      },
      runtime_artifact: { url: "https://builds.dotnet.microsoft.com/dotnet/Runtime/8.0.34/dotnet-runtime-8.0.34-linux-x64.tar.gz", algorithm: "sha512", digest: "3949c533b04b0f2b8ed7f6a595409806857891de07eca5ff2795c3ffecc5c373c8977ce296ea1124cef0890f8afeb3365a3bb8514d11a91ba79adb5c47c27ddb" },
      runtime_artifact_version: "8.0.34",
      evidence: "Microsoft official 8.0 release metadata (2026-11-10): latest runtime 8.0.34; linux-x64 runtime archive SHA-512 3949c533b04b0f2b8ed7f6a595409806857891de07eca5ff2795c3ffecc5c373c8977ce296ea1124cef0890f8afeb3365a3bb8514d11a91ba79adb5c47c27ddb. .NET 8 support ended 2026-11-10; retained only for projects declaring net8.0. SDK 8.0.426 metadata fetched 2026-10-23 (metadata SHA-256 dbb319574ff52bc3ec9873334edcde26a0e06e866d9f01a70efbc1f53ea48748).",
    },
  ] as readonly DotnetSdkDefault[],
  node: {
    version: "26.12.1",
    image: NODE_IMAGES[0]!.image,
    package_manager: "npm@11.20.0",
    artifact: {
      url: "https://nodejs.org/dist/v26.12.1/node-v26.12.1-linux-x64.tar.gz",
      algorithm: "sha256" as const,
      digest: "0fd1eb7770598f52a21995edf6ed35fc690400fa437c2386af329519e9143132",
    },
    evidence: "Node.js SHASUMS256.txt (sha256 5f4c83027c433198a63e1f15eddc5dab519e843c4e67566fe7dd33832dee67f4); official release notes record npm 11.20.0 fetched 2026-10-28",
    /** Node for the Windows part (scripts that need Windows and Chrome). Digest from the same SHASUMS256.txt, fetched 2026-10-31. */
    windows_artifact: {
      url: "https://nodejs.org/dist/v26.12.1/node-v26.12.1-win-x64.zip",
      algorithm: "sha256" as const,
      digest: "b3efd5c70cba3308ed46e7e699a9b8aac075bbc6b027fcb39c84c31acc25e2b4",
    },
  },
  /** Chrome for Testing, installed in the Windows image for scripts that drive a browser. Google publishes no checksum, so the digest is the SHA-256 of the file as downloaded on 2026-10-31 (208152768 bytes). */
  chrome: {
    version: "156.0.8078.80",
    artifact: {
      url: "https://storage.googleapis.com/chrome-for-testing-public/156.0.8078.80/win64/chrome-win64.zip",
      algorithm: "sha256" as const,
      digest: "16edb57d6107bf1c48a7c149b8d78b155fe614410093796dd72441fd6640540f",
    },
    evidence: "Chrome for Testing last-known-good-versions-with-downloads.json, Stable channel, fetched 2026-10-31",
  },
  cxx_standard: null,
  python: null,
} as const;
