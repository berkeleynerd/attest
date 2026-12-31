# Browsing the signed sample offline

## Recommendation

For [attest #6](https://github.com/berkeleynerd/attest/issues/6), keep the
loopback reader as a test fixture. For everyday use, let the operator choose
several files once in the existing extension and keep the list in the current
tab until cleared. Recheck the selected file on every visit. Retain the
extension's independently configured signing key and its isolated reading view.

## What the operator needs

The [third sample article](https://github.com/berkeleynerd/smol/blob/62a91f54d9c090239b77c347c34d4858e36523b4/testdata/sites/sample/content/pages/article-3.md)
refers to two articles and a reference page. The single-file reader disables
document links. Starting with Article 3, consulting the other three files and
returning to Article 3 takes five file selections. A persistent list within
the tab lets the operator switch between those pages without reopening the
file picker or enabling links in the signed content.

## What we tried

In Firefox, the same five selections worked in two experiments using the four
ordinary signed HTML files from `smol/testdata/sites/sample`.

| Trial | How the operator switches pages | What it requires |
| --- | --- | --- |
| Read-only loopback prototype | A list links to a separate local URL for each file. | A running process, an ephemeral port and an in-memory copy of the sample. |
| Standalone browser demo | A list selects one of four embedded files for local verification. | The demo bundles the sample, verifier and test public key. It opens directly from disk. |

The list provided the browsing convenience in both trials. We found no need
for a listening process in this workflow. Revisit that choice if another
client needs to address pages by URL. The standalone comparison used a fixed
sample. Selecting multiple arbitrary files in the extension remains a proposed
change.

Both experiments use disposable test identities. A key bundled with a demo
cannot establish a real publisher's identity. Each signature covers one file.
It makes no claim about the names, order or completeness of the collection.

## Run the loopback trial

Use the sibling checkouts and dependencies from the
[shared signing check](README.md#check-a-signed-page-across-all-three-projects).
From `attest`, run the automated check or start the interactive sample.

```sh
../attest-web/node_modules/.bin/tsx --test test/archive.test.ts
../attest-web/node_modules/.bin/tsx test/archive-demo.ts
```

Open the printed URL. Choose `article-3.html`, then `article-1.html`,
`article-2.html`, `reference.html`, and finally `article-3.html` again.
The active filename and verification result stay outside the document.
Press Ctrl+C to stop the reader.

The demo builds and signs the four sample pages, copies their bytes and
public key into memory, and removes the temporary site and keyrings before
listening on `127.0.0.1`. Only GET requests for the session index and its
four named pages are supported. Requests never select filesystem paths.
There is no LAN sharing, remote retrieval, decryption or key management.

On each page request the prototype calls the extension's `checkFile` and
passes only an authenticated prefix to `readingView`. The response contains
a sandboxed frame only if both checks pass. The test covers a changed file,
a different expected signer, and a correctly signed file with an external
image. Each leaves the document hidden. It also checks that returning to
Article 3 reads the file again.
