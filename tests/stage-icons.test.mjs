import "./setup.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { STAGE_ABOUT, STAGE_ICONS, STAGE_LABELS, STAGE_ORDER } = await import("@/lib/stages");

test("every check has a name, a description and an icon of its own", () => {
  for (const id of [...STAGE_ORDER, "screenshots"]) {
    assert.ok(STAGE_LABELS[id] && STAGE_ABOUT[id] && STAGE_ICONS[id], id);
  }
  const icons = Object.values(STAGE_ICONS);
  assert.equal(new Set(icons).size, icons.length);
});
