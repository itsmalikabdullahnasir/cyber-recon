import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { describeInput, parseInput } = await import("@/components/console/parse");

test("one box takes a name, an address, a URL or a list", () => {
  assert.deepEqual(parseInput("https://Example.com/login").targets, ["example.com"]);
  assert.deepEqual(parseInput("[2606:4700::1]:443").targets, ["2606:4700::1"]);
  const list = parseInput("example.com, 8.8.8.8\nexample.com;*.example.org\nnope 10.0.0.1 8.8.8.0/24");
  assert.deepEqual(list.targets, ["example.com", "8.8.8.8", "example.org"]);
  assert.deepEqual(list.invalid, ["nope", "10.0.0.1", "8.8.8.0/24"]);
  assert.equal(describeInput(list), "3 targets, 3 not valid");
  assert.equal(describeInput(parseInput("example.com")), "1 target");
  assert.equal(describeInput(parseInput("nope")), "1 not valid");
  assert.deepEqual(parseInput("  "), { targets: [], invalid: [], hosts: [], problem: null });
});

test("JSON lists, with hosts when names come with addresses", () => {
  assert.deepEqual(parseInput('["a.example.com","8.8.8.8"]').targets, ["a.example.com", "8.8.8.8"]);
  const rows = parseInput(JSON.stringify([
    { subdomain: "A.example.com", ip: "8.8.8.8", cloudflare: "true" },
    { host: "b.example.com", ip: "10.0.0.1" },
    { subdomain: "https://c.example.com/x", ip: "8.8.8.8:443" },
    { subdomain: { nested: true }, ip: "8.8.8.8" }, 7, null,
  ]));
  assert.deepEqual(rows.targets, ["a.example.com", "b.example.com", "c.example.com"]);
  assert.equal(rows.invalid.length, 3);
  assert.deepEqual(rows.hosts, [
    { name: "a.example.com", ip: "8.8.8.8", cdn: true },
    { name: "b.example.com", ip: null, cdn: false },
    { name: "c.example.com", ip: "8.8.8.8", cdn: false },
  ]);
  assert.deepEqual(parseInput('[{"domain":"example.com"}]').hosts, []);
  assert.match(parseInput('["example.com",').problem, /JSON/);
});
