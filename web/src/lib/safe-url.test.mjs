import assert from "node:assert/strict";
import test from "node:test";
import {
  safeDownloadFilename,
  safeHttpsUrl,
  safeInternalHref,
} from "./safe-url.ts";

test("safeHttpsUrl allows https URLs and rejects javascript/data/http schemes", () => {
  assert.equal(safeHttpsUrl("https://example.com/a?x=1"), "https://example.com/a?x=1");
  assert.equal(safeHttpsUrl("http://example.com/a"), null);
  assert.equal(safeHttpsUrl("javascript:alert(1)"), null);
  assert.equal(safeHttpsUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(safeHttpsUrl("https://evil.test\n"), "https://evil.test/");
  assert.equal(safeHttpsUrl("not a url"), null);
  assert.equal(safeHttpsUrl(""), null);
});

test("safeInternalHref encodes query values and refuses protocol-relative paths", () => {
  assert.equal(
    safeInternalHref("/function/tasks/detail", "id", "abc/../../admin?x=1"),
    "/function/tasks/detail?id=abc%2F..%2F..%2Fadmin%3Fx%3D1",
  );
  assert.equal(safeInternalHref("/chat", "c", 42), "/chat?c=42");
  assert.throws(() => safeInternalHref("//evil.example/x", "id", "1"));
  assert.throws(() => safeInternalHref("javascript:alert(1)", "id", "1"));
});

test("safeDownloadFilename strips path separators and control characters", () => {
  assert.equal(safeDownloadFilename("../../secret.json"), "secret.json");
  assert.equal(safeDownloadFilename("report\r\n.json"), "report.json");
  assert.equal(safeDownloadFilename(".."), "download.json");
});
