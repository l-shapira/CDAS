# cdas-scanners: the Stage 11 scanner image. Every input is pinned (2026-10-21); nothing is fetched by tag or without a checksum.
# Build:   node scripts/fetch-scanner-debs.mjs <dir>   then   docker build --platform linux/amd64 --provenance=false -t cdas-scanners:pinned-2026-10-21 -f Dockerfile <dir>
# The resulting image digest, and each binary's sha256 and version, must be verified and approved before the catalog may use it
# (packages/runner/src/scanner-provisioning.ts, scanner-identity.ts). The unpinned predecessor is archived at
# E:\code-review\temp\archive\Dockerfile.cdas-scanners.unpinned-2026-10-21.

# Stage 1: verified third-party archives. ADD --checksum refuses any byte difference; extraction runs with no network.
# Builder base = the approved python:3.12-slim-bookworm runtime image (python-images.ts).
FROM python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS artifacts
# OpenSSF Scorecard v5.0.0 release archive; sha256 from the release's scorecard_checksums.txt.
ADD --checksum=sha256:c2c66209330afe53d2e5457f4834d73cae480ffad76cfedde8186c3862205962 \
    https://github.com/ossf/scorecard/releases/download/v5.0.0/scorecard_5.0.0_linux_amd64.tar.gz /src/scorecard.tar.gz
# zizmor 0.9.2 manylinux x86_64 wheel; sha256 = PyPI's published digest. zizmor is a static binary inside the wheel: no pip, no Python at runtime.
ADD --checksum=sha256:fc2935c8bfbe0825ac0d9272c6e97195016586dffc9edaa67a92c15cb5657dd6 \
    https://files.pythonhosted.org/packages/b7/7c/256d460f09d41c3a530832c75ff3aa772b01485f23b28bb32dd312e87da4/zizmor-0.9.2-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl /src/zizmor.whl
RUN mkdir -p /out /tmp/sc /tmp/zz \
    && tar -xzf /src/scorecard.tar.gz -C /tmp/sc scorecard-linux-amd64 \
    && install -m 0755 /tmp/sc/scorecard-linux-amd64 /out/scorecard \
    && python -I -m zipfile -e /src/zizmor.whl /tmp/zz \
    && install -m 0755 /tmp/zz/zizmor-0.9.2.data/scripts/zizmor /out/zizmor \
    && printf '%s  %s\n' \
       2b72eb0105806ec046ae49f114ebfb018f327cd27c809715153b26f8a3e93b25 /out/scorecard \
       02f4bd2afbc48492dddcf6739df636b79ee7059271179f814ab427f06eb0292c /out/zizmor \
       | sha256sum -c -

# Stage 2: the scanner image. Base = the approved CDAS sandbox node image (node:22-bookworm-slim, Node 22.23.3), which the sandbox probe needs.
FROM node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392

# OS packages: the exact closure of default-jre-headless=2:1.17-74, openjdk-17-jre-headless=17.0.20.1+1-1~deb12u1,
# git=1:2.39.5-0+deb12u3 and ca-certificates=20250419~deb12u2 on snapshot.debian.org 20261021T000000Z (bookworm, -updates,
# -security), fetched beforehand by scripts/fetch-scanner-debs.mjs: every .deb's SHA-256 comes from the snapshot's signed Packages
# index. The build context is that script's output directory (debs/ + SHA256SUMS + closure.json). The hashes are checked again here
# and the packages are installed offline; this step never contacts a package server.
# Only what the scanners need at runtime: Java (dependency-check), git (gitleaks, scorecard), CA certificates (database updaters).
COPY debs/ /tmp/cdas-debs/
RUN cd /tmp/cdas-debs && sha256sum -c --strict SHA256SUMS \
    && test "$(ls *.deb | wc -l)" = "$(wc -l < SHA256SUMS)" \
    && dpkg -i *.deb \
    && printf '%s\n' ca-certificates=20250419~deb12u2 default-jre-headless=2:1.17-74 git=1:2.39.5-0+deb12u3 \
       openjdk-17-jre-headless=17.0.20.1+1-1~deb12u1 > /tmp/expected \
    && dpkg-query -W -f '${Package}=${Version}\n' ca-certificates default-jre-headless git openjdk-17-jre-headless | sort > /tmp/actual \
    && diff /tmp/expected /tmp/actual \
    && mkdir -p /usr/share/cdas && cp closure.json /usr/share/cdas/scanner-debs-closure.json \
    && cd / && rm -rf /tmp/cdas-debs /tmp/expected /tmp/actual

# .NET SDK for cdas-roslyn C# analyzer builds, from the official mcr.microsoft.com image (pinned by digest).
FROM mcr.microsoft.com/dotnet/sdk:9.0-bookworm-slim@sha256:0d39c903b0d36bc1c8b7e0f76de8e88b0cfa0c7edfa0a76c58bbdde29a3c8ae3 AS dotnet-sdk

# Scanner binaries from their official images, each pinned by the registry digest verified 2026-10-21 (linux/amd64).
COPY --from=zricethezav/gitleaks:v8.21.2@sha256:0e99e8821643ea5b235718642b93bb32486af9c8162c8b8731f7cbdc951a7f46 /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=aquasec/trivy:0.76.0@sha256:2416d1f74045b57274df1a340eee6b510cacd73c66a6ccb8da092b117eb7d222 /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=ghcr.io/google/osv-scanner:v1.9.0@sha256:870c5460d0fb091f06a0159a32a75fb3b6a68adad1f5f08b819e5a5f389dc128 /osv-scanner /usr/local/bin/osv-scanner
COPY --from=owasp/dependency-check:10.0.4@sha256:893c545536f21a69360ca687df09a3aa9ac529c2a7d3f9e640cb3c35ece3eac4 /usr/share/dependency-check /usr/share/dependency-check
COPY --from=artifacts /out/scorecard /usr/local/bin/scorecard
COPY --from=artifacts /out/zizmor /usr/local/bin/zizmor
COPY --from=dotnet-sdk /usr/bin/dotnet /opt/dotnet/dotnet
COPY --from=dotnet-sdk /usr/share/dotnet /usr/share/dotnet

# The build fails unless every scanner executable is byte-identical to the catalog (scanner-provisioning.ts binary.sha256).
# The installed package list is recorded in the image for provenance review.
RUN ln -s /usr/share/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check \
    && printf '%s  %s\n' \
       464510f25086c73de22c7ea21649a67e398a1afe8def9be884955042ccb6f8e9 /usr/local/bin/gitleaks \
       1f889576636db0623539cb339df7d06c40ebf39e7919489eafa1160e29808f19 /usr/local/bin/trivy \
       d9c1deedc23372a25049458e1e2f2bb9ad4098e2e2038118b9fec42f28f93ffb /usr/local/bin/osv-scanner \
       46608cb7b45fa42b0d902f264eadfc7ecad01da00764b37d0a6c49a257a30aae /usr/share/dependency-check/lib/dependency-check-core-10.0.4.jar \
       02f4bd2afbc48492dddcf6739df636b79ee7059271179f814ab427f06eb0292c /usr/local/bin/zizmor \
       2b72eb0105806ec046ae49f114ebfb018f327cd27c809715153b26f8a3e93b25 /usr/local/bin/scorecard \
       | sha256sum -c - \
    && mkdir -p /work \
    && dpkg-query -W -f '${Package}=${Version}\n' | sort > /usr/share/cdas-scanner-packages.txt

CMD ["/bin/bash"]
