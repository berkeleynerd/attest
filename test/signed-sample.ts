import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export interface SignedSample {
  dir: string;
  site: string;
  fingerprint: string;
  publicKeyHex: string;
  signPage(payload: string): Buffer;
  attest: string;
  reader: string;
  publicKey: string;
}

// Only in-memory results survive the callback. The signer and public-only
// reader always use separate disposable keyrings.
export async function withSignedSample<T>(use: (sample: SignedSample) => Promise<T>): Promise<T> {
  const root = resolve(__dirname, "..");
  const smolRoot = resolve(root, "../smol");
  const dir = mkdtempSync(join(tmpdir(), "signed-page-"));
  const signer = join(dir, "signer");
  const reader = join(dir, "reader");
  const env = { ...process.env, GNUPGHOME: signer };
  try {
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

    const signPage = (payload: string): Buffer => {
      const input = join(dir, "fixture.html");
      const output = join(dir, "fixture.attest.html");
      writeFileSync(input, payload);
      run(attest, ["sign", "-k", fingerprint, "--force", "-o", output, input]);
      return readFileSync(output);
    };

    return await use({
      dir, site, fingerprint, publicKeyHex: point.slice(2), signPage, attest, reader, publicKey,
    });
  } finally {
    for (const home of [signer, reader]) {
      spawnSync("gpgconf", ["--kill", "all"], { env: { ...env, GNUPGHOME: home } });
    }
    rmSync(dir, { recursive: true, force: true });
  }
}
