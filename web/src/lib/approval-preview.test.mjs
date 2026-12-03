import { truncateApprovalPreview } from "./approval-preview.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("approval preview keeps short and exactly 200-character JSON intact", () => {
  assert.equal(truncateApprovalPreview('{"备注":"已审核🙂"}'), '{"备注":"已审核🙂"}');

  const input = JSON.stringify({ 备注: `${"中".repeat(190)}👩🏽‍💻` });
  assert.equal(truncateApprovalPreview(input), input);
});

test("approval preview preserves the entire emoji at the truncation boundary", () => {
  const chinese = "审核".repeat(96);
  for (const emoji of ["🙂", "👩🏽‍💻", "👨‍👩‍👧‍👦", "🇨🇳"]) {
    const input = JSON.stringify({ 备注: `${chinese}${emoji}后续内容` });
    assert.equal(truncateApprovalPreview(input), `{"备注":"${chinese}${emoji}…`);
  }
});
