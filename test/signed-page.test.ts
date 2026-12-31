// Run with the sibling attest-web checkout's tsx. This is a required integration
// check, so a missing checkout, compiler, GPG or test dependency must fail it.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { verify } from "../../attest-web/src/verify-core/index";
import { parseTrailer } from "../../attest-web/src/verify-core/trailer";
import type { Verdict } from "../../attest-web/src/verify-core/types";
import { withSignedSample, type SignedSample } from "./signed-sample";

test("smol, attest and attest-web agree on one signed page", () => withSignedSample(checkPage));

async function checkPage(sample: SignedSample) {
  const { dir, site, fingerprint, publicKeyHex, attest, reader, publicKey } = sample;
  const env = { ...process.env, GNUPGHOME: reader };
  const name = "article-2.html";
  const original = readFileSync(join(site, "unsigned", name));
  const file = join(site, "public", name);
  const signed = readFileSync(file);
  assert.deepEqual(gunzipSync(readFileSync(file + ".gz")), signed);
  const extracted = join(dir, "extracted.html");
  execFileSync(attest, ["extract", "--payload-out", extracted, file], { env });
  assert.deepEqual(readFileSync(extracted), original);
  assert.deepEqual(Buffer.from(parseTrailer(signed).payload), original);

  // The reader starts with no keys and receives only the public key.
  const knownKeys: Record<string, string> = {};
  async function compare(bytes: Buffer, expected: string | undefined, exit: number,
                         cliVerdict: Verdict, browserVerdict: Verdict = cliVerdict) {
    const copy = join(dir, "copy.html");
    writeFileSync(copy, bytes);
    const args = expected ? ["verify", "--trusted", expected, copy] : ["verify", copy];
    const cli = spawnSync(attest, args, { env, encoding: "utf8" });
    assert.equal(cli.status, exit, cli.stderr + cli.stdout);
    const browser = await verify(bytes, expected ? { knownKeys, expectedFingerprint: expected } : { knownKeys });
    assert.equal(cli.stdout.split(":")[0], cliVerdict);
    assert.equal(browser.verdict, browserVerdict);
    if (exit === 0 || exit === 3) {
      assert.ok(cli.stdout.split("\n").includes("SIGNER: " + fingerprint));
      assert.equal(browser.signerFingerprint, fingerprint);
      assert.equal(browser.payloadLength, original.length);
    }
  }

  await compare(signed, fingerprint, 1, "UNKNOWN");
  execFileSync("gpg", ["--batch", "--import", publicKey], { env });
  knownKeys[fingerprint] = publicKeyHex;
  await compare(signed, fingerprint, 0, "AUTHENTIC");
  await compare(signed, undefined, 3, "CRYPTO-VALID");
  await compare(signed, "0".repeat(40), 1, "INVALID");
  const changed = Buffer.from(signed);
  changed[0] = changed.readUInt8(0) ^ 1;
  await compare(changed, fingerprint, 1, "INVALID");
  // The CLI calls broken framing INVALID. The browser reports UNKNOWN.
  await compare(Buffer.concat([signed, Buffer.from("\n")]), fingerprint, 1, "INVALID", "UNKNOWN");
}
