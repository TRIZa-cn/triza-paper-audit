# TRIZa Paper Audit 1.3.0

Local manuscript and data consistency checks. Unzip, run node --test (26 tests), then node bin/paper-audit.mjs --input spec.json --out report.json. Public, previously published citations only: --export-tic outdir, then after reviewing and consenting add --push-tic --confirm-public-push to submit to https://triza.cn/tic/. An upload receipt is not an independent review.

Requires Node.js 20 or later.

Source commit `b6b42f04dab660990074a9cc9c2caa2b4e90dfeb`

ZIP SHA-256 `1449faa7784be3b978641768cdda766370460bb2b6f9011ac873800ef94ebff3`

Verify the extracted files with `sha256sum -c SHA256SUMS.txt`.
