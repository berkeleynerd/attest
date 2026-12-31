// Run with the sibling attest-web checkout's tsx. This is a required integration
// check, so a missing checkout, compiler, GPG or test dependency must fail it.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { verify } from "../../attest-web/src/verify-core/index";
import { parseTrailer } from "../../attest-web/src/verify-core/trailer";
import type { Verdict } from "../../attest-web/src/verify-core/types";

test("smol, attest and attest-web agree on one signed page", async (t) => {
  const root = resolve(__dirname, "..");
  const smolRoot = resolve(root, "../smol");
  const dir = mkdtempSync(join(tmpdir(), "signed-page-"));
  const signer = join(dir, "signer");
  const reader = join(dir, "reader");
  const env = { ...process.env, GNUPGHOME: signer };
  t.after(() => {
    for (const home of [signer, reader]) {
      spawnSync("gpgconf", ["--kill", "all"], { env: { ...env, GNUPGHOME: home } });
    }
    rmSync(dir, { recursive: true, force: true });
  });
  mkdirSync(signer, { mode: 0o700 });
  mkdirSync(reader, { mode: 0o700 });

  function run(tool: string, args: string[], cwd = dir) {
    return execFileSync(tool, args, { cwd, env, encoding: "utf8" });
  }
  const attest = join(dir, "attest");
  const smol = join(dir, "smol");
  run("go", ["build", "-o", attest, "."], root);
  run("go", ["build", "-o", smol, "."], smolRoot);
  run("gpgconf", ["--version"]);
  run("gpg", ["--batch", "--pinentry-mode", "loopback", "--passphrase", "",
    "--quick-generate-key", "Signed page <test@example.invalid>", "ed25519", "sign", "1d"]);

  // Both readers get the same independent test identity from the disposable keyring.
  const fields = run("gpg", ["--batch", "--with-colons", "--with-key-data", "--list-keys"])
    .split("\n").map(line => line.split(":"));
  const fingerprint = fields.find(row => row[0] === "fpr")?.[9];
  const point = fields.find(row => row[0] === "pkd" && row[1] === "1")?.[3];
  assert.ok(fingerprint && /^[A-F0-9]{40}$/.test(fingerprint));
  assert.ok(point && /^40[0-9a-f]{64}$/i.test(point));
  const publicKey = join(dir, "public.gpg");
  run("gpg", ["--batch", "--output", publicKey, "--export", fingerprint]);

  const site = join(dir, "site");
  cpSync(join(smolRoot, "testdata/sites/sample"), site, { recursive: true });
  run(smol, ["build", "--unsigned", "--out", "unsigned", site]);
  run(smol, ["build", "--attest", attest, "--sign-key", fingerprint, site]);
  const name = "article-2.html";
  const original = readFileSync(join(site, "unsigned", name));
  const file = join(site, "public", name);
  const signed = readFileSync(file);
  assert.deepEqual(gunzipSync(readFileSync(file + ".gz")), signed);
  const extracted = join(dir, "extracted.html");
  run(attest, ["extract", "--payload-out", extracted, file]);
  assert.deepEqual(readFileSync(extracted), original);
  assert.deepEqual(Buffer.from(parseTrailer(signed).payload), original);

  // The reader starts with no keys and receives only the public key.
  env.GNUPGHOME = reader;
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
  run("gpg", ["--batch", "--import", publicKey]);
  knownKeys[fingerprint] = point.slice(2);
  await compare(signed, fingerprint, 0, "AUTHENTIC");
  await compare(signed, undefined, 3, "CRYPTO-VALID");
  await compare(signed, "0".repeat(40), 1, "INVALID");
  const changed = Buffer.from(signed);
  changed[0] = changed.readUInt8(0) ^ 1;
  await compare(changed, fingerprint, 1, "INVALID");
  // The CLI calls broken framing INVALID. The browser reports UNKNOWN.
  await compare(Buffer.concat([signed, Buffer.from("\n")]), fingerprint, 1, "INVALID", "UNKNOWN");
});
