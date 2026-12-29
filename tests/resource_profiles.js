"use strict";

const assert = require("node:assert/strict");
const { profile, decode, fits } = require("../static/js/resource-profiles.js");

const small = { label: "Small", cpu: 2, ram_mb: 2048, disk_gb: 30 };
const untrusted = { ...small, name: "private-vm", password: "secret", ssh_keys: ["key"], traffic_limit_bytes: 0 };
assert.deepEqual(profile("  Small ", untrusted), small);
assert.deepEqual(decode(JSON.stringify([untrusted])), [small]);
assert.deepEqual(decode(null), []);
for (const raw of ["", "[", "{}", "[null]", JSON.stringify([small, small]), JSON.stringify(Array(33).fill(small))]) {
  assert.throws(() => decode(raw));
}
for (const changed of [
  { label: "" }, { label: "x".repeat(49) }, { label: "a\nb" }, { label: 12 },
  { cpu: 0 }, { cpu: 513 }, { cpu: 1.5 }, { cpu: "2" },
  { ram_mb: 1 }, { ram_mb: 257 }, { ram_mb: 16777217 }, { disk_gb: -1 }, { disk_gb: 1048577 },
]) {
  assert.throws(() => decode(JSON.stringify([{ ...small, ...changed }])));
}

// A previously valid size can exceed host capacity today.
const field = max => ({
  value: "original",
  cloneNode: () => ({ checkValidity() { return Number(this.value) <= max; } }),
});
const form = { elements: { cpu: field(8), ram_mb: field(8192), disk_gb: field(64) } };
assert.equal(fits(form, small), true);
assert.equal(fits(form, { ...small, disk_gb: 80 }), false);
for (const current of Object.values(form.elements)) assert.equal(current.value, "original");
console.log("Resource templates store only safe fields and respect current node limits.");
