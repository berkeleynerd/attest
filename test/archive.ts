// An experiment for issue #6. The listener only knows the in-memory test files.
// Requests cannot name paths on disk, run the signer or supply their own keys.
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { checkFile } from "../../attest-web/src/extension/viewer/check";
import { readingView } from "../../attest-web/src/extension/viewer/policy";
import type { SignedSample } from "./signed-sample";

export function sampleArchive({ site, fingerprint, publicKeyHex }: SignedSample) {
  const names = ["article-1.html", "article-2.html", "article-3.html", "reference.html"];
  const files = names.map(name => new File([readFileSync(join(site, "public", name))], name));
  return { files, expectedFingerprint: fingerprint, knownKeys: { [fingerprint]: publicKeyHex } };
}

type Archive = ReturnType<typeof sampleArchive>;
type Selection = { file: File; message: string; srcdoc?: string };

async function select(file: File, archive: Archive): Promise<Selection> {
  const result = await checkFile(file, archive);
  if (result.verdict !== "AUTHENTIC") return { file, message: result.reason };
  const view = readingView(result.payload);
  const message = "Valid signature from the expected test key.";
  return view.allowed
    ? { file, message, srcdoc: view.srcdoc }
    : { file, message: message + " Display blocked. " + view.reason };
}

function escape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function render({ files, expectedFingerprint }: Archive, page?: Selection): string {
  const links = files.map(file =>
    `<a href="./${encodeURIComponent(file.name)}"${file === page?.file ? ' aria-current="page"' : ""}>${escape(file.name)}</a>`
  ).join("");
  const state = !page ? "idle" : page.srcdoc ? "verified" : "withheld";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sample archive · attest</title>
<style>
* { box-sizing: border-box }
body { margin: 0; color: #19343a; background: #f1f5f4; font: 1rem/1.5 system-ui, sans-serif }
header { background: #17363d; color: white; padding: 1rem 4%; font-weight: 600 }
header span { margin-left: 1rem; color: #a4ddd0; font-size: .9rem }
main { display: grid; grid-template-columns: 14rem 1fr; gap: 2rem; margin: 2rem auto; width: min(92%, 74rem) }
h1 { margin: 0; font: 2rem Georgia, serif; overflow-wrap: anywhere }
h2 { font-size: .9rem; color: #486165; margin: .75rem 0 }
nav { display: grid; gap: .3rem }
a { color: #075d54; padding: .65rem .85rem; border-radius: .4rem; overflow-wrap: anywhere }
a:hover { background: #dceae6 }
a[aria-current] { background: #075d54; color: white; text-decoration: none }
code { display: block; overflow-wrap: anywhere; color: #405c61; font-size: .875rem }
section { min-width: 0 }
p { margin: .75rem 0 1.25rem }
.verified { color: #066455 }
.withheld { color: #923717 }
iframe { display: block; width: 100%; height: 70vh; border: 1px solid #cedcd8; background: white }
@media (max-width: 45rem) {
  main { grid-template-columns: 1fr; gap: 1.5rem; margin: 1rem auto }
  nav { grid-template-columns: repeat(2, 1fr) }
}
</style></head><body>
<header>attest <span>Offline sample · Test keys only</span></header>
<main><aside><h2>Sample files</h2><nav aria-label="Sample pages">${links}</nav>
<h2>Expected test key</h2><code>${escape(expectedFingerprint)}</code></aside>
<section><h1>${page ? escape(page.file.name) : "Browse the smol sample"}</h1>
<p class="${state}">${page ? escape(page.message) : "Choose a file. Each selection gets a separate signature and display check."}</p>
${page?.srcdoc ? `<iframe title="Verified document" sandbox="" referrerpolicy="no-referrer" srcdoc="${escape(page.srcdoc)}"></iframe>` : ""}
</section></main></body></html>`;
}

export async function startArchive(archive: Archive) {
  const root = "/" + randomUUID() + "/";
  const routes = new Map(archive.files.map(file => [root + encodeURIComponent(file.name), file]));
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    const file = routes.get(req.url ?? "");
    if (req.headers.host !== "127.0.0.1:" + req.socket.localPort || (!file && req.url !== root)) {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== "GET") {
      res.writeHead(405, { Allow: "GET" }).end();
      return;
    }
    try {
      const page = file ? await select(file, archive) : undefined;
      const body = render(archive, page);
      res.writeHead(page && !page.srcdoc ? 422 : 200, { "Content-Type": "text/html; charset=utf-8" }).end(body);
    } catch {
      res.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing loopback address");
  return {
    url: `http://${address.address}:${address.port}${root}`,
    close: () => server[Symbol.asyncDispose](),
  };
}
