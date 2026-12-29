import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

const suites = readdirSync("tests").filter(name => name.endsWith("_browser.mjs")).sort();
if (!suites.includes("console_browser.mjs")) throw Error("Console browser regression suite missing");
for (const suite of suites) {
  console.log("Running", suite);
  const result = spawnSync(process.execPath, [join("tests", suite)], { stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}
