# TRIZa Paper Audit 1.2.0

Local manuscript and data consistency checks. Unzip, run node --test (21 tests), then node bin/paper-audit.mjs --input spec.json --out report.json. Public, previously published citations only: --export-tic outdir, then after reviewing and consenting add --push-tic --confirm-public-push to submit to https://triza.cn/tic/. An upload receipt is not an independent review.

Requires Node.js 20 or later.

Source commit `cd4f5b2998cf1ff02c5819092bc0722e9ce3da5e`

ZIP SHA-256 `794eea1a2c756346d880e58e26b3755185c1303e115290b99a08985a00e85ad7`

Verify the extracted files with `sha256sum -c SHA256SUMS.txt`.
