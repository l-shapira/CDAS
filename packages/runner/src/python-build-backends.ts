import { hashJson } from "@cdas/core";
import type { LockedPackage, LockPlan } from "./python-lock.js";
import { normalizeName } from "./python-markers.js";

/**
 * The CDAS-pinned build-backend set (user decisions 2026-10-21: build requirements come from the repository's lockfile when it
 * locks them, otherwise from this set; the "full proposed set" was approved). Lockfiles rarely lock the PEP 517 backend an sdist
 * builds with, and builds are offline, so CDAS supplies these exact, hash-pinned wheels to the BUILDER container only; they are
 * never installed into the environment reviewed code runs with. Each entry is the newest final release that was at least 14 days
 * old on 2026-10-21, with its single py3-none-any wheel and the SHA-256 PyPI published for it. The set is closed under its
 * own runtime dependencies for Python >= 3.11. Left out on purpose: maturin (the builder images have no Rust toolchain) and
 * scikit-build-core (no cmake/ninja); an sdist needing them, or any backend not listed and not locked, fails its build with
 * pip's reason. Changing an entry is a reviewed CDAS code change.
 */

interface PinnedWheel { name: string; version: string; filename: string; url: string; sha256: string }

const PINNED: readonly PinnedWheel[] = [
  { name: "setuptools", version: "84.0.0", filename: "setuptools-84.0.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/95/9c/c510029fc6ef33a6275cd2c5d3cecd6613dfd6aa401d57c54f1c18852ccf/setuptools-84.0.0-py3-none-any.whl",
    sha256: "51a52592b3b99e102b609654876bd65f19f999935166d1352678931132b0c670" },
  { name: "wheel", version: "0.48.0", filename: "wheel-0.48.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/2e/29/69cfbb602cd91690c55d38ba9fe53e6a7e76a6fa647bf38f19c138d25449/wheel-0.48.0-py3-none-any.whl",
    sha256: "3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab" },
  { name: "flit-core", version: "4.1.0", filename: "flit_core-4.1.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/38/2a/8ea4bd54734f0fcbb507c28cb6b79d72f528e40498178a01cb35fc5d686f/flit_core-4.1.0-py3-none-any.whl",
    sha256: "17398cdd2c38b24047a5a9c93089ec5c0bf12ec3d1469bbf69c27ed7965299db" },
  { name: "poetry-core", version: "2.5.0", filename: "poetry_core-2.5.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/b7/25/7ed0a2ea4fe12f7fd0394387b5debbcd6fdbd06e5ac9daab96ba11471da8/poetry_core-2.5.0-py3-none-any.whl",
    sha256: "98ee465b66f7e14bb9fbe68fb5e00d0cff184f036993ec94610ae4b5612f3add" },
  { name: "hatchling", version: "1.32.4", filename: "hatchling-1.32.4-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/5f/80/91f51f439c05d4ec4623c22928ce16a938d6d793bf709477830823497859/hatchling-1.32.4-py3-none-any.whl",
    sha256: "08ecf7548fb48205e7f213d70c71e67b8271b7242093dc3f1da578b42c734a2c" },
  { name: "pdm-backend", version: "2.5.0", filename: "pdm_backend-2.5.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/5e/a6/c743c589188f9e45e1a7c8f3e2e725f9b5df5decd72779fbfc1695b45866/pdm_backend-2.5.0-py3-none-any.whl",
    sha256: "5b8746b567a16a1fd506ce66ee28e89d46374526f52238aa1b96cc2c08245c63" },
  { name: "setuptools-scm", version: "10.3.4", filename: "setuptools_scm-10.3.4-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/da/f5/54538a1f17ea753c42b0928dc2e62986d463f8c393340b9a1e602f2d4dd9/setuptools_scm-10.3.4-py3-none-any.whl",
    sha256: "82f34c3e3084fc2b57d397200637cc13f2338004052d2fee47baa5f0e902464e" },
  { name: "hatch-vcs", version: "0.5.0", filename: "hatch_vcs-0.5.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/5f/48/1f85cee4b7b4f40b9b814b1febbc661bda6ced9649e410a0b74f6e415dd0/hatch_vcs-0.5.0-py3-none-any.whl",
    sha256: "b49677dbdc597460cc22d01b27ab3696f5e16a21ecf2700fb01bc28e1f2a04a7" },
  { name: "cython", version: "3.3.0", filename: "cython-3.3.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/bf/77/67b0b24e45073a699610e50f00c18474ff9b09ea29ecc95083bdf5e60acd/cython-3.3.0-py3-none-any.whl",
    sha256: "9b24b5c8cd536946b62086fcafee6d5509d3f549f72d553d2336af87ffbe0da1" },
  { name: "packaging", version: "26.3", filename: "packaging-26.3-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/63/34/ba1c580383c9eada3711951fef0795c80b829a078d72188184bcab9dd527/packaging-26.3-py3-none-any.whl",
    sha256: "d7193f7c8e4e93f444fde0262bf90af30e16fa0ad0ad44cb553c87339b23cd1c" },
  { name: "pathspec", version: "1.1.1", filename: "pathspec-1.1.1-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/f1/d9/7fb5aa316bc299258e68c73ba3bddbc499654a07f151cba08f6153988714/pathspec-1.1.1-py3-none-any.whl",
    sha256: "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189" },
  { name: "pluggy", version: "1.6.0", filename: "pluggy-1.6.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/54/20/4d324d65cc6d9205fabedc306948156824eb9f0ee1633355a8f7ec5c66bf/pluggy-1.6.0-py3-none-any.whl",
    sha256: "e920276dd6813095e9377c0bc5566d94c932c33b27a3e3945d8389c374dd4746" },
  { name: "trove-classifiers", version: "2026.9.21.13", filename: "trove_classifiers-2026.9.21.13-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/30/81/0da8afb52a71d0a4f2bd3152357b1a441e393b286374802b9d3addab4ab5/trove_classifiers-2026.9.21.13-py3-none-any.whl",
    sha256: "8b1ff4f9c191b1040b71c37f1e445ab99732911e3cd91de52838453a854d7a17" },
  { name: "tomlkit", version: "0.15.1", filename: "tomlkit-0.15.1-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/13/bc/8c13eb66537dce1d2bd3a57132902f38d0e7f5bb46fa9f4daed9fe9d76ee/tomlkit-0.15.1-py3-none-any.whl",
    sha256: "177a05aece5a8ca5266fd3c448abb47b8d352f09d477d3ca8332db4d89b24304" },
  { name: "vcs-versioning", version: "2.6.0", filename: "vcs_versioning-2.6.0-py3-none-any.whl",
    url: "https://files.pythonhosted.org/packages/73/1d/ad4064bf12f4503bf61e65d74c93c523672776d25ee0a06aaf42ae09ef3f/vcs_versioning-2.6.0-py3-none-any.whl",
    sha256: "f8bebd1302ebc12e67ceb30fc7dd698ec969414b6fa43b30c3f14ac9b1e72c41" },
];

export const BUILD_BACKEND_SET_PATH = "cdas:build-backends";

/** The pinned set as lockfile entries. */
export const BUILD_BACKENDS: readonly LockedPackage[] = PINNED.map((p) => ({ name: normalizeName(p.name), version: p.version, files: [{ filename: p.filename, url: p.url, sha256: p.sha256 }] }));

/**
 * The pinned wheels to offer a build, minus every project the repository's lockfile already locks (by normalized name): the
 * lockfile's version always wins, and pip never sees two versions of one project.
 */
export function buildBackendPlan(plan: LockPlan): LockPlan {
  const locked = new Set(plan.packages.map((p) => normalizeName(p.name)));
  const packages = BUILD_BACKENDS.filter((b) => !locked.has(b.name));
  return {
    format: "pylock", path: BUILD_BACKEND_SET_PATH, sha256: hashJson(BUILD_BACKENDS), groups: [], packages,
    notes: [...locked].filter((n) => BUILD_BACKENDS.some((b) => b.name === n)).map((n) => `${n}: the version locked by ${plan.path} is used for builds instead of the CDAS-pinned one`),
  };
}
