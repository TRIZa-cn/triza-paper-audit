# TRIZa Paper Audit 1.1.1

Local manuscript and data consistency checks. Unzip, run node --test (18 tests), then node bin/paper-audit.mjs --input spec.json --out report.json. Public, previously published citations only: --export-tic outdir, then after reviewing and consenting add --push-tic --confirm-public-push to submit to https://triza.cn/tic/. An upload receipt is not an independent review.

Requires Node.js 20 or later.

Source commit `a31dc281248b680727986cc008460d16aeab651e`

ZIP SHA-256 `03b04a042ad90ed27202108dd1f34f7f01c5db5838632dcb9f695a27a95d9f1b`

Verify the extracted files with `sha256sum -c SHA256SUMS.txt`.
