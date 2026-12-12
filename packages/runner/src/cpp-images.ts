/**
 * The approved C++ base image set (user decision 2026-10-28; Stage 10.8).
 * Pinned by exact multi-platform index digest.
 */

export interface CppImage {
  image: string;
  gcc: string;
  debian: string;
  buildPackages: readonly { name: string; version: string }[];
  glibc: readonly [number, number];
  evidence: string;
}

export const CPP_IMAGES: readonly CppImage[] = [
  {
    image: "gcc@sha256:435c3cbc2ad1c25fbc1684c367808ff0ca2035a1bed56734a40165ab5cd7e3bd",
    gcc: "14.4.0",
    debian: "trixie",
    // Exact package versions are pinned. Signed Debian InRelease and Packages
    // indexes authenticate these build prerequisites, including GLFW's X11 stack.
    buildPackages: [
      { name: "autoconf-archive", version: "20220903-3" },
      // PostgreSQL's vcpkg port generates parser sources with bison.
      { name: "bison", version: "2:3.8.2+dfsg-1+b2" },
      { name: "flex", version: "2.6.4-8.2+b4" },
      { name: "libxinerama-dev", version: "2:1.1.4-3+b4" },
      { name: "libxcursor-dev", version: "1:1.2.3-1" },
      { name: "xorg-dev", version: "1:7.7+24+deb13u1" },
      { name: "libglu1-mesa-dev", version: "9.0.2-1.1+b3" },
      { name: "pkg-config", version: "1.8.1-4" },
    ],
    glibc: [2, 41],
    evidence: "Docker Hub library/gcc tag 14.4.0-trixie looked up 2026-10-28; GCC 14.4.0 confirmed by docker run",
  },
];
