import { CPP_IMAGES } from "./cpp-images.js";
import { NODE_IMAGES } from "./node-images.js";

/**
 * The known-working Python image set (pyinstalls.txt, user decisions 2026-10-21). CDAS-owned and version-keyed: a repository
 * declaration resolves to the closest available runtime in python-runtime.ts, with the selected version and any difference
 * reported. Each runtime image has a builder image with the same Python version and glibc, used only to build
 * sdists into wheels with no network (python-deps.ts). Adding a version is a reviewed CDAS code change.
 */

export interface PythonImage {
  /** `major.minor` the entry serves. */
  minor: "3.11" | "3.12" | "3.13" | "3.14";
  /** Exact interpreter version inside both images (verified in-container by the sandbox probe). */
  python: string;
  /** ensurepip version measured in the immutable execution image. */
  pip: string;
  /** Slim execution image, pinned by digest. */
  image: string;
  /** Full (non-slim) image with compilers and headers, pinned by digest. Never used to run reviewed code. */
  builder: string;
  /** The tag each digest was resolved from on 2026-10-21 (documentation only; tags are never used to pull or run). */
  tags: { image: string; builder: string };
  /** glibc of both images; selects compatible manylinux wheels. */
  glibc: readonly [number, number];
  debian: "bookworm" | "trixie";
}

export const PYTHON_IMAGES: readonly PythonImage[] = [
  {
    minor: "3.11", python: "3.11.17", pip: "24.0", glibc: [2, 36], debian: "bookworm",
    image: "python@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf",
    builder: "python@sha256:c255868cf24d6ca01031d262fa952f59b108b96776625f3d7f1af85d5f28e26a",
    tags: { image: "python:3.11-slim-bookworm", builder: "python:3.11.17-bookworm" },
  },
  {
    minor: "3.12", python: "3.12.15", pip: "25.0.1", glibc: [2, 36], debian: "bookworm",
    image: "python@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70",
    builder: "python@sha256:903c1a88edb0a18dbc4e02ef07545d18eefea9839ee40761266a640f8d5213d6",
    tags: { image: "python:3.12-slim-bookworm", builder: "python:3.12.15-bookworm" },
  },
  {
    minor: "3.13", python: "3.13.16", pip: "26.2.1", glibc: [2, 36], debian: "bookworm",
    image: "python@sha256:73aa5faee130c60da030e105ec971ccf57473fbd22ce73bd6fc9ba99a40b838d",
    builder: "python@sha256:dc02fc25f16160c36dee14de37869973422b2fa9e0096888328793c949c166df",
    tags: { image: "python:3.13.16-slim-bookworm", builder: "python:3.13.16-bookworm" },
  },
  {
    minor: "3.14", python: "3.14.8", pip: "26.2.1", glibc: [2, 41], debian: "trixie",
    image: "python@sha256:fbecd461fc72d21b2143c6eaba25143738079154a6d0ea3da3aec724f50eed4a",
    builder: "python@sha256:484d69f37ccf7dfa527c4ce7db8894f543a6455123dc873765f629f970795326",
    tags: { image: "python:3.14.8-slim-trixie", builder: "python:3.14.8-trixie" },
  },
];

/** The only CPU architecture CDAS executes on (wheel platform tags are matched against it). */
export const PYTHON_ARCH = "x86_64";

/** The interpreter an approved execution or builder image provides, or null for an image CDAS does not know. */
export function imageInterpreter(image: string): "node" | "python" | null {
  if (PYTHON_IMAGES.some((p) => p.image === image || p.builder === image)) return "python";
  // The approved C++ images carry python3, so the same standard-library self-test proves the container limits (no version pin applies).
  if (CPP_IMAGES.some((c) => c.image === image)) return "python";
  if (NODE_IMAGES.some((n) => n.image === image) || image.startsWith("cdas-scanners@sha256:")) return "node";
  return null;
}

/** The entry a runtime OR builder image belongs to (both carry the same interpreter and glibc). */
export const pythonImageFor = (image: string): PythonImage | undefined => PYTHON_IMAGES.find((p) => p.image === image || p.builder === image);
/** True only for a builder image: the one kind of container allowed writable CDAS mounts (offline sdist builds). */
export const isBuilderImage = (image: string): boolean => PYTHON_IMAGES.some((p) => p.builder === image);
