import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { explainVector, versionText, weakness } = await import("@/lib/cve");
const say = (vector) => Object.fromEntries(explainVector(vector).map((row) => [row.label, row.text]));

test("a CVSS vector in plain words", () => {
  const dns = say("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H");
  assert.match(dns["Attack from"], /internet/);
  assert.match(dns["How hard"], /^Hard/);
  assert.match(dns["Account needed"], /^No/);
  assert.match(dns["What the attacker gets"], /^Full control/);
  assert.equal(say("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:N/A:H")["What the attacker gets"], "Can read a part, stop everything");
});

test("CVSS 4 uses other names for the same things", () => {
  const v4 = say("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N");
  assert.match(v4["How hard"], /special situation/);
  assert.match(v4["Needs a victim to click"], /normal use/);
  assert.equal(v4["What the attacker gets"], "Can read everything");
});

test("an unknown vector says nothing", () => {
  for (const vector of [null, "", "AV:N/AC:L/Au:N/C:P/I:P/A:P"]) assert.deepEqual(explainVector(vector), []);
});

test("versions and kinds of flaws", () => {
  const range = { from: "", fixed: "", last: "", single: false };
  assert.equal(versionText({ ...range, from: "10.0", fixed: "10.9" }), "10.0 to before 10.9");
  assert.equal(versionText({ ...range, last: "2.0" }), "Up to 2.0");
  assert.equal(versionText(range), "All versions");
  assert.equal(weakness("CWE-416").name, "Use after free");
  assert.deepEqual(weakness("CWE-99999"), { name: "CWE-99999", text: "", url: "https://cwe.mitre.org/data/definitions/99999.html" });
});
