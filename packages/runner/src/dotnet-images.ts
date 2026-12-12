/** Microsoft Artifact Registry image manifests, pinned to the linux/amd64 child manifest. */
export const DOTNET_SDK_IMAGES = {
  "10.0.402": {
    tag: "mcr.microsoft.com/dotnet/sdk:10.0.402",
    reference: "mcr.microsoft.com/dotnet/sdk@sha256:8dd1a57fe6b7b8b1b357635db67e272c2f9e9d76d1dd0a32711c4c33c57d7b43",
    digest: "8dd1a57fe6b7b8b1b357635db67e272c2f9e9d76d1dd0a32711c4c33c57d7b43",
    index_digest: "747cbade5bfd918a175ac32f8f1d931edec2c7d0d5397a3de72eaef1ac1f66d2",
    config_digest: "7ca4958c64b7f73fea033fc86c35eca186fc3313cab3df4bf85134691d86724d",
    os: "linux",
    architecture: "amd64",
    sdk: "10.0.402",
    runtime: "10.0.13",
    evidence: "Microsoft Artifact Registry manifest fetched 2026-10-23 for tag mcr.microsoft.com/dotnet/sdk:10.0.402; index sha256:747cbade5bfd918a175ac32f8f1d931edec2c7d0d5397a3de72eaef1ac1f66d2 contains linux/amd64 manifest sha256:8dd1a57fe6b7b8b1b357635db67e272c2f9e9d76d1dd0a32711c4c33c57d7b43; config confirms DOTNET_SDK_VERSION=10.0.402, DOTNET_VERSION=10.0.13, linux/amd64, Ubuntu 24.04",
  },
  "8.0.426": {
    tag: "mcr.microsoft.com/dotnet/sdk:8.0.426",
    reference: "mcr.microsoft.com/dotnet/sdk@sha256:d344d0c2551d7ebab37feeaf88fa170bc5f343241a5271fdbc06abde515e9290",
    digest: "d344d0c2551d7ebab37feeaf88fa170bc5f343241a5271fdbc06abde515e9290",
    index_digest: "738f72aff955d5c5690e06b6fc8ecd1b90ead564099a257ac528ff720b8da85f",
    config_digest: "db3dfac55a5c16330415842ce4bfc60fa67f4daf9b77bafcda3a1548b53d39b4",
    os: "linux",
    architecture: "amd64",
    sdk: "8.0.426",
    runtime: "8.0.32",
    evidence: "Microsoft Artifact Registry manifest fetched 2026-10-23 for tag mcr.microsoft.com/dotnet/sdk:8.0.426; index sha256:738f72aff955d5c5690e06b6fc8ecd1b90ead564099a257ac528ff720b8da85f contains linux/amd64 manifest sha256:d344d0c2551d7ebab37feeaf88fa170bc5f343241a5271fdbc06abde515e9290; config confirms DOTNET_SDK_VERSION=8.0.426, DOTNET_VERSION=8.0.32, linux/amd64",
  },
} as const;

/**
 * Windows Server Core LTSC 2019 .NET SDK image, for Windows 10 hosts (build 17763 to 20347) that run it under Hyper-V isolation.
 * Only .NET 8 is pinned: Microsoft publishes .NET 10 for this base only as previews (up to 10.0.100-preview.5, checked 2026-10-30).
 */
export const DOTNET_WINDOWS_2019_SDK_IMAGES = {
  "8.0.426": {
    tag: "mcr.microsoft.com/dotnet/sdk:8.0.426-windowsservercore-ltsc2019",
    reference: "mcr.microsoft.com/dotnet/sdk@sha256:1702676e055e30bed17d255fac54883eb7ebc09a33706e79ba243b5a8c763e28",
    digest: "1702676e055e30bed17d255fac54883eb7ebc09a33706e79ba243b5a8c763e28",
    config_digest: "ff715605292d88514daf52138b606e21b00b6218795a38e360b8149b4c90b5b7",
    os: "windows",
    architecture: "amd64",
    sdk: "8.0.426",
    runtime: "8.0.32",
    /** `docker image inspect` Size after the pull on 2026-10-31: the unpacked size on disk. The download itself is smaller. */
    unpacked_bytes: 6_443_390_802,
    evidence: "Microsoft Artifact Registry manifest fetched 2026-10-30 for tag mcr.microsoft.com/dotnet/sdk:8.0.426-windowsservercore-ltsc2019; manifest sha256:1702676e055e30bed17d255fac54883eb7ebc09a33706e79ba243b5a8c763e28 (re-fetched by digest and matched); config sha256:ff715605292d88514daf52138b606e21b00b6218795a38e360b8149b4c90b5b7",
  },
} as const;

/** The unpacked size of a pinned Windows image when CDAS has measured it, else null (the size is then reported as not known). */
export function windowsImageUnpackedBytes(reference: string): number | null {
  for (const img of Object.values(DOTNET_WINDOWS_2019_SDK_IMAGES)) if (img.reference === reference) return img.unpacked_bytes;
  return null;
}

/** Stage 15e Windows Server Core LTSC 2022 .NET SDK image manifests, pinned by exact manifest digest. */
export const DOTNET_WINDOWS_SDK_IMAGES = {
  "10.0.402": {
    tag: "mcr.microsoft.com/dotnet/sdk:10.0.402-windowsservercore-ltsc2022",
    reference: "mcr.microsoft.com/dotnet/sdk@sha256:c8fce7fc19f1e42a4135411c0ef1f70e425d113d22145d2e384eb3856a098a80",
    digest: "c8fce7fc19f1e42a4135411c0ef1f70e425d113d22145d2e384eb3856a098a80",
    config_digest: "d8c794c98489b189e62c6d61e65c10fece118837995f2a37d188210e6369f410",
    os: "windows",
    architecture: "amd64",
    sdk: "10.0.402",
    runtime: "10.0.13",
    evidence: "Microsoft Artifact Registry manifest fetched 2026-10-24 for tag mcr.microsoft.com/dotnet/sdk:10.0.402-windowsservercore-ltsc2022; manifest sha256:c8fce7fc19f1e42a4135411c0ef1f70e425d113d22145d2e384eb3856a098a80; config sha256:d8c794c98489b189e62c6d61e65c10fece118837995f2a37d188210e6369f410",
  },
  "8.0.426": {
    tag: "mcr.microsoft.com/dotnet/sdk:8.0.426-windowsservercore-ltsc2022",
    reference: "mcr.microsoft.com/dotnet/sdk@sha256:1c44908869d463f917c4933389de1458cf9df235b80ab5a434f58ae9329ce31b",
    digest: "1c44908869d463f917c4933389de1458cf9df235b80ab5a434f58ae9329ce31b",
    config_digest: "e921826df1006473e2cd4684e9cbc998a1b7f81f5c2baacef7d1513d33cc0029",
    os: "windows",
    architecture: "amd64",
    sdk: "8.0.426",
    runtime: "8.0.32",
    evidence: "Microsoft Artifact Registry manifest fetched 2026-10-24 for tag mcr.microsoft.com/dotnet/sdk:8.0.426-windowsservercore-ltsc2022; manifest sha256:1c44908869d463f917c4933389de1458cf9df235b80ab5a434f58ae9329ce31b; config sha256:e921826df1006473e2cd4684e9cbc998a1b7f81f5c2baacef7d1513d33cc0029",
  },
} as const;

