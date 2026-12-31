import { sampleArchive, startArchive } from "./archive";
import { withSignedSample } from "./signed-sample";

async function main() {
  // Finish signing and remove the disposable keyrings before opening the port.
  const files = await withSignedSample(async sample => sampleArchive(sample));
  const reader = await startArchive(files);
  console.log("Open the signed smol sample at", reader.url);
  console.log("Press Ctrl+C to stop the reader.");
  process.once("SIGINT", () => void reader.close());
  process.once("SIGTERM", () => void reader.close());
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
