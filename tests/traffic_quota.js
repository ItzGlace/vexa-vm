"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

// Exercise the panel's actual conversions without starting the page handlers.
const source = fs.readFileSync("static/js/app.js", "utf8");
const { normalizeVm, quotaGiB, quotaUpdate, defaultQuotaUpdate } = vm.runInNewContext(
  source.replace(/\}\)\(\);\s*$/, "return { normalizeVm, quotaGiB, quotaUpdate, defaultQuotaUpdate }; })();"),
  { document: { addEventListener() {} } },
);
const GiB = 1024 ** 3;
const update = (...args) => ({ ...quotaUpdate(...args) });

// Opening the resource editor and saving another field must preserve every
// quota, including legacy 0 / NULL and values that are not whole GiB.
for (const previous of [null, 0, 1, 10_000, 2_000_000_001, 1024 * GiB, Number.MAX_SAFE_INTEGER]) {
  const { trafficLimit, trafficUsed } = normalizeVm({ traffic_limit_bytes: previous, traffic_used_bytes: 750_000 });
  assert.equal(trafficUsed, 750_000);
  const displayed = quotaGiB(trafficLimit);
  assert.equal(displayed, (previous ?? 0) / GiB);
  assert.deepEqual(update(String(displayed), trafficLimit), {});
  assert.deepEqual(update("", trafficLimit), {});
}

// An omitted value lets the server resolve the default. Explicit zero is an
// unlimited request and must go through server policy checks.
assert.deepEqual(update(""), {});
assert.deepEqual(update("  "), {});
assert.deepEqual(update("0"), { traffic_limit_bytes: 0 });
assert.deepEqual(update("0", null), {});
assert.deepEqual(update("0", GiB), { traffic_limit_bytes: 0 });
assert.deepEqual(update("1.25", null), { traffic_limit_bytes: GiB + GiB / 4 });
assert.deepEqual(update("0.5", GiB), { traffic_limit_bytes: GiB / 2 });
assert.deepEqual(update("1024"), { traffic_limit_bytes: 1024 * GiB });
assert.deepEqual({ ...defaultQuotaUpdate("") }, {});
assert.deepEqual({ ...defaultQuotaUpdate("0") }, { default_traffic_quota_bytes: 0 });
assert.deepEqual({ ...defaultQuotaUpdate("0", null) }, {});
assert.deepEqual({ ...defaultQuotaUpdate(String(2_000_000_001 / GiB), 2_000_000_001) }, {});
assert.deepEqual({ ...defaultQuotaUpdate("1.25") }, { default_traffic_quota_bytes: GiB + GiB / 4 });

for (const invalid of ["bad", "-1", "1e-999", "NaN", "Infinity", String(0.75 / GiB), String(2 ** 23)]) {
  assert.throws(() => quotaUpdate(invalid, GiB), `invalid quota input: ${invalid}`);
}

console.log("Traffic quota edits preserve exact byte limits and distinguish default from unlimited");
