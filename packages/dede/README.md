# DEDE

This private workspace contains the DEDE runtime used by CDAS. The JavaScript, TypeScript declarations, and generated environment schema under `dist/` are the maintained runtime inputs for this checkout. The root TypeScript build consumes the declarations and leaves the distributed files in place.

The initial workspace was imported byte for byte from the DEDE `0.4.0-dev.7` distribution. Its original SHA-256 was `934a5fbd70c19ca4502ccec6d1f06fd65c6463e1c6962be828a5b58fb042487f`. The CDAS rename updated the import name in the bundle loader instructions and the generated schema identifier. The renamed distribution SHA-256 is `dad9153e3682a1defb05b1e565c837a29ebac2d43dd131513b798bf17f7000f9`. `cdas_get_status` reports the fingerprint of the files MCP loaded. Run the DEDE contract tests with `npm run test:dede-contract` from the repository root.
