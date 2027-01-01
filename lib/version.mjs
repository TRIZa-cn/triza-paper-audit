import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8").replace(/^\uFEFF/, ""));
if (pkg.name !== "triza-paper-audit" || !/^\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?$/i.test(pkg.version)) {
  throw new Error("Invalid triza-paper-audit package metadata");
}
export const VERSION = pkg.version;
export const SOURCE = pkg.name + "/" + VERSION;
