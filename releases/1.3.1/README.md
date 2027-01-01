# TRIZa Paper Audit 1.3.1

Local manuscript and data consistency checks. Unzip, run node --test (27 tests), then node bin/paper-audit.mjs --input spec.json --out report.json. Public, previously published citations only: --export-tic outdir, then after reviewing and consenting add --push-tic --confirm-public-push to submit to https://triza.cn/tic/. An upload receipt is not an independent review.

Requires Node.js 20 or later.

Source commit `1c5c8ec310a5450d73ef98a3f58180cfd2a590e0`

ZIP SHA-256 `3f111e282e87823a414daee8a3e4c7b2a135e2985850876c674ba6e20ee88626`

Verify the extracted files with `sha256sum -c SHA256SUMS.txt`.
