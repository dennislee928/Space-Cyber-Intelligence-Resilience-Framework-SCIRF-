// SCIRF → erh-guardian-agent Node wrapper.
// Loads mcp-worker/src/gate.ts (fetched from the locked M4 commit, hash-checked
// by the Python side) and scores one JSON request per stdin line:
//   {"text": "..."}  →  {"riskScore": n, "ethicalValue": n, "complexity": n}
// Node >= 22.18 / 24 runs the TypeScript module directly (type stripping).
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const gate = await import(pathToFileURL(process.argv[2]).href);
const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  if (!line.trim()) continue;
  try {
    const { text } = JSON.parse(line);
    process.stdout.write(JSON.stringify(gate.guardianRisk(text)) + "\n");
  } catch (e) {
    process.stdout.write(JSON.stringify({ error: String(e) }) + "\n");
  }
}
