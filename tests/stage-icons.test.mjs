import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { STAGE_ABOUT, STAGE_GROUPS, STAGE_ICONS, STAGE_LABELS, STAGE_ORDER, STAGE_TOOLS, toolIcon, toolsOf, toolUse } = await import("@/lib/stages");

test("every check has a name, a description and an icon of its own", () => {
  for (const id of [...STAGE_ORDER, "screenshots"]) {
    assert.ok(STAGE_LABELS[id] && STAGE_ABOUT[id] && STAGE_ICONS[id], id);
  }
  assert.deepEqual(STAGE_GROUPS.flatMap((group) => group.stages).sort(), [...STAGE_ORDER, "screenshots"].sort());
  const icons = Object.values(STAGE_ICONS);
  assert.equal(new Set(icons).size, icons.length);
});

test("every check says which tool it runs", () => {
  for (const id of [...STAGE_ORDER, "screenshots"]) {
    assert.ok(STAGE_TOOLS[id], id);
    assert.ok(toolsOf(id).names.length > 0, id);
  }
  assert.deepEqual(toolsOf("api_fuzz"), { names: ["ffuf"], builtIn: false });
  assert.deepEqual(toolsOf("web_headers"), { names: ["built in"], builtIn: true });
  assert.deepEqual(toolsOf("not-a-check").names, []);
});

test("every program on the server says what it is for", () => {
  for (const name of ["subfinder", "dnsx", "httpx", "nuclei", "nmap", "feroxbuster", "whatweb", "wafw00f", "nikto", "testssl", "katana", "jsluice", "ffuf", "gowitness", "waymore", "chromium"]) {
    assert.ok(toolUse(name), name);
    assert.notEqual(toolIcon(name), "tool", name);
  }
});
