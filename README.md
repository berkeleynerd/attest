# attest

`attest` is a small Go command-line utility for signing and verifying single-file HTML documents. It signs the exact HTML bytes with a GPG detached OpenPGP signature, then appends a hidden HTML-comment evidence trailer containing the signature and metadata.

## Operator policy before 1.0

The goal is for one operator to sign a document and verify its exact bytes
offline. A valid signature and a match to an independently trusted signer
are separate results. Defer freshness, post-quantum cryptography and protocol
versioning. Existing format markers do not imply a compatibility commitment.
Only the operator can explicitly authorize a 1.0 release. Passing tests or
completing the milestone does not authorize one.

## What it proves

With `--trusted FULL_FINGERPRINT`, successful verification proves `AUTHENTIC`: the signed bytes match the detached signature, and the signer fingerprint exactly matches a verifier-supplied trusted fingerprint.

Without `--trusted`, successful cryptographic verification is only `CRYPTO-VALID`: some key available in the local GPG keyring made a mathematically valid signature over these bytes. Authenticity is not established.

## What it does not prove

- It does not prove the intended person or organization signed the file unless a trusted fingerprint matches.
- It does not auto-import keys, trust embedded keys, or retrieve keys from the network.
- Verification depends on local GPG keyring contents; two users may see different results for the same file.
- `created_utc` is metadata only, not a trusted timestamp.
- Evidence hashes are diagnostic. The OpenPGP detached signature is the adversary-resistant integrity check.
- Post-quantum signatures are not implemented in this MVP. Do not use ML-KEM/Kyber as signatures; they are for key establishment/encryption.

Do not put real production signing keys into cloud workspaces or other untrusted environments.

## Build and test

```sh
go build -o attest .
go test ./...
```

The application uses only the Go standard library. The only external runtime dependency is the local `gpg` executable.

### Check a signed page across all three projects

With sibling checkouts named `attest`, `smol` and `attest-web`, run these
commands from `attest`. Use Go 1.26 or newer for `smol`, Node 24, npm and GnuPG
with `gpg`, `gpg-agent` and `gpgconf` available.

```sh
(cd ../attest-web && npm ci --ignore-scripts)
../attest-web/node_modules/.bin/tsx --test test/signed-page.test.ts
```

The test uses a temporary site and a disposable Ed25519 key. It compares a
real signed `.html` page with its gzip copy and the extracted original, then
checks the CLI and TypeScript verdicts with and without an expected signer.
It fails if a required checkout or tool is missing. Standalone `go test ./...`
still works without the sibling projects and skips GPG tests if GPG is absent.

### Try the offline archive experiment

The [archive assessment](ARCHIVE.md) compares ways to browse the four signed
`smol` sample pages. With the same test dependencies as above, run
`../attest-web/node_modules/.bin/tsx test/archive-demo.ts` from this directory
and open the printed loopback URL. Press Ctrl+C to stop. The demo uses only
sample files and a disposable test key. It adds no commands to the Go binary.

## Usage

Options must appear before the input file because the CLI uses Go's standard `flag` package.

Correct:

```sh
attest sign -k ABCD1234 page.html
```

Not supported:

```sh
attest sign page.html -k ABCD1234
```

### Sign

```sh
attest sign -k KEY page.html
```

By default this writes `page.attest.html`. Use `--force` to overwrite.
`--strip-existing` re-signs the extracted original bytes after checking the
existing trailer, payload length and hashes. It does not verify the previous
signature. To edit a signed page, extract the payload first, edit it and
sign the edited file.

### Verify with a trusted fingerprint

Use full fingerprints for trust decisions:

```sh
attest verify --trusted ABCD1234EF567890ABCD1234EF567890ABCD1234 page.attest.html
```

Success prints:

```text
AUTHENTIC: signature verified and trusted fingerprint matched
HASH: sha256 and sha512 match
SIGNER: ABCD1234EF567890ABCD1234EF567890ABCD1234
TRUST: trusted fingerprint matched
```

### Verify without a trusted fingerprint

```sh
attest verify page.attest.html
```

A cryptographically valid signature without a trust anchor prints `CRYPTO-VALID` and exits 3:

```text
CRYPTO-VALID: signature math verified
HASH: sha256 and sha512 match
SIGNER: ABCD1234EF567890ABCD1234EF567890ABCD1234
WARNING: no trusted fingerprint supplied; authenticity is not established
```

### Prepare for offline verification

You can verify saved pages on a replacement computer without internet access
or the private signing key if you prepare in advance.

- Back up the signed files and the signer's public OpenPGP certificate offline.
- Independently confirm the full signing key or subkey fingerprint and store it separately.
- Save trusted copies of `attest` and GnuPG for the replacement system.
- Import the certificate into a fresh keyring and [test verification](#verify-with-a-trusted-fingerprint) offline.

### Extract manually

```sh
attest extract \
  --payload-out page.payload.html \
  --sig-out page.sig.asc \
  --evidence-out page.evidence.json \
  page.attest.html

gpg --verify page.sig.asc page.payload.html
```

`extract` does not run GPG verification.

### Protect existing files

Both `extract` and `verify` accept `--payload-out`, `--sig-out` and
`--evidence-out`. Choose a new file for each output. If you intentionally
want to replace an existing regular file, add `--force` before the input.
It applies to every requested output.

Even with `--force`, the signed input and each output must be distinct
files. Both commands reject symbolic links at the output filename, pipes
and devices, including `/dev/stdout`. If a destination is refused, the
command exits 2 without changing any of the files. This check does not
provide rollback for I/O failures once writing has started.

`--force` does not change verification. With no trusted fingerprint, a
valid signature still gives `CRYPTO-VALID` and exit 3. A signer mismatch
does not write any outputs.

## Trailer format

See [Signing one document](SPEC.md) for the byte layout, evidence fields,
verification results and practical limits.

The final file is:

```text
[signed HTML bytes][attestation trailer]
```

The signed payload is every byte before this exact start marker:

```text
\n<!--ATTEST EVIDENCE V1\n
```

The trailer body is standard Base64-encoded JSON wrapped at 76 characters per line, followed by this exact end marker:

```text
\nATTEST END-->\n
```

The trailer is not part of the signed payload. The tool does not parse HTML, canonicalize HTML, normalize line endings, trim whitespace, or rewrite signed payload bytes.

Signing explicitly requests a binary-document OpenPGP signature, even if the
local GPG configuration enables text mode. Verification accepts only binary
signatures: text-mode signatures normalize line endings and cannot establish
byte-exact authorship. Recomputed diagnostic hashes cannot repair an altered
payload's signature, and appended bytes after the final trailer are rejected.

`smol` validates XHTML5 and self-contained resources before delegating signing,
then validates the final document and verifies signatures during publishing.
The manifest is optional metadata inside the signed page; no manifest is
required by `attest verify`.

## Git EOL warning

Git EOL normalization can break signatures because the payload is signed as raw bytes. This repository includes:

```gitattributes
*.attest.html -text
```

Use the same rule for repositories that store signed artifacts.
