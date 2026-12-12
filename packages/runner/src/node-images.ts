/**
 * The approved Node.js image set (user decision 2026-10-28).
 * Node 26.12.1 is the active LTS default; Node 24.22.1 stays approved for projects that name it.
 */

export interface NodeImage {
  version: string;
  line: string;
  image: string;
  package_manager: string;
  artifact: {
    url: string;
    algorithm: "sha256";
    digest: string;
  };
  support_ends: string;
  evidence: string;
}

export const NODE_IMAGES: readonly NodeImage[] = [
  {
    version: "26.12.1",
    line: "26",
    image: "node@sha256:52dd743dc3b494cba5bc8c13507ac984507addb8a087c626dc98dcffa53133d4",
    package_manager: "npm@11.20.0",
    artifact: {
      url: "https://nodejs.org/dist/v26.12.1/node-v26.12.1-linux-x64.tar.gz",
      algorithm: "sha256" as const,
      digest: "0fd1eb7770598f52a21995edf6ed35fc690400fa437c2386af329519e9143132",
    },
    support_ends: "2029-04-30",
    evidence: "Node.js SHASUMS256.txt (sha256 5f4c83027c433198a63e1f15eddc5dab519e843c4e67566fe7dd33832dee67f4); official release notes record npm 11.20.0 fetched 2026-10-28",
  },
  {
    version: "24.22.1",
    line: "24",
    image: "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a",
    package_manager: "npm@11.19.1",
    artifact: {
      url: "https://nodejs.org/dist/v24.22.1/node-v24.22.1-linux-x64.tar.gz",
      algorithm: "sha256" as const,
      digest: "eb6728e77c576a35162c122c45ccadf224d89ff00abc8dae46cc2897c6002d7c",
    },
    support_ends: "2028-04-30",
    evidence: "Node.js SHASUMS256.txt (sha256 fdfbffc969c0f604beff0124d409b33a43b53f5c681d6220f80023e0d6df9dc4); official release notes record npm 11.19.1 fetched 2026-10-27; image digest 6449e19d... is an earlier build of Node 24.22.1 and is kept on purpose because the sandbox default image uses it",
  },
];
