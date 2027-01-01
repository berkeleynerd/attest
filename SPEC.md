# Signing one document

This describes the current files produced by `attest`. The operator signs a
document with GPG and can verify it offline with the corresponding public key.
To identify the expected signer, supply the full signing fingerprint obtained
independently of the document.

## Signed bytes

The file is the concatenation of four byte strings, in order.

| Part | Contents | Signed |
| --- | --- | --- |
| Payload | Every byte of the original document | Yes |
| Start marker | `\n<!--ATTEST EVIDENCE V1\n` | No |
| Evidence | Base64 of the UTF-8 JSON object described below | No |
| End marker | `\nATTEST END-->\n` | No |

Each `\n` in a marker is one LF byte (`0x0a`). Each marker must occur exactly
once. The end marker's final LF must be the last byte in the file. If the
original document ends with LF, two LF bytes precede `<!--ATTEST`. The first
belongs to the signed document and the second starts the marker.
The signer also rejects a payload ending in either marker without its final
LF. Appending the trailer would complete that marker and make the boundary
ambiguous. Other payloads need no final newline.

GPG signs the payload as a detached OpenPGP binary document (class `00`).
Text-mode signatures are rejected because they allow line-ending changes.
The CLI never parses HTML or normalizes the payload. Any embedded `smol`
manifest is covered like the rest of the document. The filename, HTTP headers
and evidence comment are outside the signature.

## Evidence

The writer uses standard padded Base64, wrapping at 76 characters with LF
between lines. The reader removes ASCII spaces, tabs, LF, CR, form feeds and
vertical tabs from the evidence body before strict Base64 decoding.

| JSON field | Writer output |
| --- | --- |
| `format`, `version` | The existing literals `"attest-evidence-v1"` and `1` |
| `signed_prefix.length` | Payload length in bytes |
| `signed_prefix.sha256`, `signed_prefix.sha512` | Lowercase hexadecimal digests of the payload |
| `signatures` | One array entry with `kind` set to `openpgp-detached`, `profile` set to `gpg-classical` and `armor` containing the ASCII-armored signature |
| `created_utc`, `tool` | RFC 3339 UTC time and the writing tool's name and version |

The CLI checks the format literals, payload length and both hashes, accepting
either case for hex digits. It selects the first `openpgp-detached` entry and
requires nonempty armor. The hashes help diagnose file changes. Only signature
verification checks authorship. The timestamp, profile and tool metadata carry
no authority.

## Operations

- `sign` refuses either reserved marker in the input. With `--strip-existing`,
  plain input is signed as supplied. If a marker is present, the existing
  framing, evidence, length and hashes must pass the checks above. The signer
  replaces the trailer and signs exactly the recovered payload.
- `extract` performs the same structural and digest checks and writes the
  requested payload, signature or decoded JSON. Neither extraction nor
  stripping verifies the previous signature. Run `verify` first if that matters.
- `verify` checks the evidence and then asks GPG to verify the detached
  signature against the payload using the local keyring. The CLI compares the
  actual signing fingerprint with any supplied `--trusted` values, ignoring
  whitespace and case.

For `extract` and `verify`, check all output destinations before writing
content. Refuse existing files unless `--force` is supplied. Always reject
non-regular outputs, symbolic links at the destination and aliases of the
input or another output. A refused destination leaves the set unchanged
and returns exit 2. Only `AUTHENTIC` and `CRYPTO-VALID` can write outputs
during verification.

| Verify exit | Result |
| --- | --- |
| 0 | `AUTHENTIC` — valid signature matching an expected fingerprint |
| 3 | `CRYPTO-VALID` — valid signature with no expected fingerprint supplied |
| 1 | `INVALID`, `UNKNOWN`, `EXPIRED` or `REVOKED`, including a signer mismatch or unavailable public key |
| 2 | Usage, file I/O or tool execution error |

If GPG cannot start or exits unsuccessfully without emitting a status
record, `verify` reports the tool error on stderr and exits 2. When GPG
reports a missing key or unusable signature data, `verify` returns
`UNKNOWN` and exits 1.

## Practical limits

The CLI reads the entire file into memory and uses temporary files for GPG.
It has no fixed size ceiling. For use with the browser extensions, keep the
complete decompressed file, including the trailer, at or below 16 MiB. The
shared signing profile uses an OpenPGP v4 EdDSALegacy signature with Ed25519
and SHA-256, SHA-384 or SHA-512. GPG supports additional profiles. A verified
signature makes no claim about safe rendering or the accuracy of the content.
