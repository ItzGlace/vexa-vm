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

const { sizingLink, parseSizes, offerReuse } = require("../static/js/resource-profiles.js");
const selected = { ...untrusted, vcpus: 4, memory_mib: 4096, disk_gib: 40, uuid: "do-not-copy", mac_address: "52:54:00:aa:bb:cc" };
const link = sizingLink(selected);
assert.equal(link, "/vms/create#sizes=4,4096,40");
assert.deepEqual(parseSizes(link.slice(link.indexOf("#"))), { label: "Reuse", cpu: 4, ram_mb: 4096, disk_gb: 40 });
for (const bad of ["#sizes=1,512,0", "#sizes=2,4096,20&token=ignored", "#sizes=1,999,5", "#sizes=1e2,512,5"]) {
  assert.throws(() => parseSizes(bad));
}

(async () => {
  const messages = [];
  global.window = { VexaPanel: { toast: (message, type) => messages.push(type) } };
  global.location = { pathname: "/vms/create", search: "", hash: "#sizes=4,4096,40" };
  global.history = { replaceState: (_, __, path) => assert.equal(path, "/vms/create") };
  const capacity = { cpu: 8, ramMiB: 8192, diskGiB: 512 };
  await offerReuse(form, { ...capacity, cpu: 2 }, () => assert.fail("Out of capacity"));
  assert.deepEqual(messages, ["error"]);
  await offerReuse(form, capacity, () => false);
  for (const current of Object.values(form.elements)) {
    assert.equal(current.value, "original");
    current.dispatchEvent = (event) => assert.equal(event.type, "change");
  }
  await offerReuse(form, capacity, ({ message }) => message.includes("4096 MiB"));
  assert.deepEqual(Object.values(form.elements).map(item => item.value), ["4", "4096", "40"]);
  assert.deepEqual(messages, ["error", "success"]);
  console.log("Resource reuse validates capacity, isolates the original VM and requires confirmation.");
})().catch(error => { console.error(error); process.exitCode = 1; });
