import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { sampleArchive, startArchive } from "./archive";
import { withSignedSample } from "./signed-sample";

test("browse the signed smol sample one independently verified file at a time", async t => {
  const { archive, dir, blocked } = await withSignedSample(async sample => ({
    archive: sampleArchive(sample),
    dir: sample.dir,
    blocked: new File([Uint8Array.from(sample.signPage(
      '<p>Hidden text</p><img src="https://example.invalid/photo">'
    ))], "blocked.html"),
  }));
  assert.equal(existsSync(dir), false, "the keyrings and site must be gone before listening");
  const [first, second, third, reference] = archive.files;
  assert.ok(first && second && third && reference);
  const damaged = new Uint8Array(await first.arrayBuffer());
  damaged[0] = damaged[0]! ^ 1;
  archive.files.push(new File([damaged], "changed.html"), blocked);
  const read = t.mock.method(third, "arrayBuffer");
  const reader = await startArchive(archive);
  t.after(reader.close);
  const base = new URL(reader.url);
  assert.equal(base.hostname, "127.0.0.1");
  const index = await fetch(base);
  assert.equal(index.status, 200);
  const html = await index.text();
  for (const file of archive.files) assert.ok(html.includes(`href="./${file.name}"`));
  assert.doesNotMatch(html, /<iframe|Valid signature/);
  assert.equal(read.mock.callCount(), 0, "the file list carries no signature verdict");

  async function open(file: File, expected: string) {
    const response = await fetch(new URL(file.name, base));
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.match(response.headers.get("content-security-policy")!, /default-src 'none'/);
    const body = await response.text();
    assert.ok(body.includes(archive.expectedFingerprint));
    assert.match(body, /Valid signature from the expected test key/);
    assert.match(body, /<iframe [^>]*sandbox="" [^>]*srcdoc="/);
    assert.ok(body.includes(`&lt;h1&gt;${expected}&lt;/h1&gt;`));
    assert.doesNotMatch(body, /ATTEST EVIDENCE|&lt;a href=/);
  }
  async function withheld(url: URL, message: RegExp) {
    const response = await fetch(url);
    assert.equal(response.status, 422);
    const body = await response.text();
    assert.match(body, message);
    assert.doesNotMatch(body, /<iframe|Hidden text|ATTEST EVIDENCE|Lorem ipsum/);
  }

  await open(third, "Article 3");
  await open(first, "Article 1");
  await withheld(new URL("changed.html", base), /failed the signature check/);
  await open(second, "Article 2");
  await withheld(new URL(blocked.name, base), /Valid signature.*Display blocked/);
  await open(reference, "Sample Reference");
  await open(third, "Article 3");
  assert.equal(read.mock.callCount(), 2, "each visit must verify its own bytes");

  const other = await startArchive({ ...archive, expectedFingerprint: "0".repeat(40) });
  t.after(other.close);
  await withheld(new URL(first.name, other.url), /signing key differs/);
  for (const path of ["/", "unknown", "article-1.html.gz", "article-1.html?file=reference.html"]) {
    const response = await fetch(new URL(path, base));
    assert.equal(response.status, 404);
    assert.equal(await response.text(), "");
  }
  const write = await fetch(new URL(first.name, base), { method: "POST" });
  assert.equal(write.status, 405);
  assert.equal(write.headers.get("allow"), "GET");
});
