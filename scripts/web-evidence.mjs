#!/usr/bin/env node
// Signed records of testnet transfers. Each record keeps the manifest and spec sums it ran against beside it:
//   <name>.md (hashes), <name>.manifest.json, <name>.manifest.SHA256SUMS, <name>.runs.json, <name>.json[.sig]
//   node scripts/web-evidence.mjs generate <name> [signing-key]   re-reads every transaction on chain, writes (and signs)
//   node scripts/web-evidence.mjs verify                          every record, against its own configuration
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const at = (p) => path.join(ROOT, p);
const sha = (p) => createHash("sha256").update(fs.readFileSync(at(p))).digest("hex");
const json = (p) => JSON.parse(fs.readFileSync(at(p), "utf8"));
const DIR = "evidence/e01/testnet";
const NS = "orbitra-release-evidence";
const CURRENT = "web-current";
// web-release reads its hashes from cctp-web.md, the name it was signed with.
const RECORDS = { "web-release": "cctp-web.md", [CURRENT]: "web-current.md" };
const LIMITATIONS = {
  [CURRENT]: [
    "The CCTP transfer was sent with the Stellar CLI, not the app.",
    "LayerZero and Axelar ran on a local app instance with a scripted wallet; their treasuries exist only in its database.",
    "The runs happened on successive builds, not all on generatedAtCommit.",
    "Stellar checks cover the contract called, not the calls it made internally.",
    "Rejected deposit, retry and reclaim were not run on this deployment.",
  ],
};
const files = (name) => ({
  record: `${DIR}/${name}.json`,
  manifest: `${DIR}/${name}.manifest.json`,
  sums: `${DIR}/${name}.manifest.SHA256SUMS`,
  runs: `${DIR}/${name}.runs.json`,
  hashes: `${DIR}/${RECORDS[name]}`,
});

// Stellar contract address (strkey "C...") from the 32 raw bytes.
function contractId(raw) {
  const data = Buffer.concat([Buffer.from([2 << 3]), raw]);
  let crc = 0;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = (crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1) & 0xffff;
  }
  const bits = [...Buffer.concat([data, Buffer.from([crc & 0xff, crc >> 8])])].map((b) => b.toString(2).padStart(8, "0")).join("");
  return bits.match(/.{1,5}/g).map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[parseInt(c.padEnd(5, "0"), 2)]).join("");
}

// Returns the on-chain facts and `touched`: the contracts the transaction called or that logged in it.
async function readChain(manifest, network, hash) {
  if (network === "Stellar") {
    const base = `https://horizon-testnet.stellar.org/transactions/${hash}`;
    const tx = await (await fetch(base)).json();
    if (tx.successful !== true) throw new Error(`Stellar ${hash} not successful`);
    const ops = (await (await fetch(`${base}/operations`)).json())._embedded.records;
    const touched = ops
      .filter((op) => op.parameters?.[0]?.type === "Address")
      .map((op) => contractId(Buffer.from(op.parameters[0].value, "base64").subarray(-32)));
    return { height: tx.ledger, to: null, at: tx.created_at, touched };
  }
  const receipt = async (url) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [hash] }),
    });
    return (await res.json()).result;
  };
  // Public RPCs prune history and answer null; only then ask the archive host. A found receipt is never overridden.
  const r = (await receipt(manifest.runtime.sepoliaRpcUrl)) ?? (await receipt(process.env.ORBITRA_SEPOLIA_ARCHIVE_RPC_URL || "https://sepolia.drpc.org"));
  if (!r) throw new Error(`Sepolia ${hash} receipt unavailable on both RPCs`);
  if (r.status !== "0x1") throw new Error(`Sepolia ${hash} not successful`);
  return { height: Number(r.blockNumber), to: r.to, touched: [r.to, ...r.logs.map((log) => log.address)] };
}

// Each run must touch a contract of its own configuration: the pinned manifest or what runs.json declares for it.
async function checked(manifest, extra, t) {
  const { touched, ...facts } = await readChain(manifest, t.network, t.hash);
  const allowed = [...Object.values(manifest.contracts).flatMap(Object.values), ...Object.keys(extra[t.run] ?? {})].map((a) => a.toLowerCase());
  if (!touched.some((a) => allowed.includes(a.toLowerCase()))) throw new Error(`${t.network} ${t.hash} (${t.run}) used no contract of its configuration`);
  return facts;
}

// Sections and rows of the human-readable record are the only source of hashes.
function recorded(file) {
  const out = [];
  let section = "";
  for (const line of fs.readFileSync(at(file), "utf8").split("\n")) {
    if (line.startsWith("## ")) section = line.slice(3);
    const m = line.match(/^\|\s*([^|]+?)\s*\|\s*(Stellar|Sepolia)\s*\|\s*`((?:0x)?[0-9a-f]{64})`/);
    if (m) out.push({ run: section, step: m[1], network: m[2], hash: m[3] });
  }
  if (!out.length) throw new Error(`no transactions found in ${file}`);
  return out;
}

async function verify(name) {
  const f = files(name);
  if (!fs.existsSync(at(`${f.record}.sig`))) throw new Error(`no signature (${f.record}.sig)`);
  execFileSync(
    "ssh-keygen",
    ["-Y", "verify", "-f", at("evidence/lead/allowed-signers"), "-I", "orbitra-host-a", "-n", NS, "-s", at(`${f.record}.sig`)],
    { input: fs.readFileSync(at(f.record)), stdio: ["pipe", "ignore", "pipe"] },
  );
  const r = json(f.record);
  const manifest = json(f.manifest);
  if (r.specDigest !== sha(f.sums)) throw new Error("spec digest drift");
  if (r.configDigest !== sha(f.manifest)) throw new Error("manifest changed since signing");
  if (manifest.specDigest !== r.specDigest) throw new Error("manifest.specDigest differs");
  if (JSON.stringify(r.contracts) !== JSON.stringify(manifest.contracts)) throw new Error("contracts differ from the manifest");
  const extra = json(f.runs).runs;
  for (const t of r.transactions) {
    const facts = await checked(manifest, extra, t);
    if (facts.height !== t.height || facts.to !== t.to) throw new Error(`${t.network} ${t.hash} differs from the record`);
  }
  return r.transactions.length;
}

const [mode, name, key] = process.argv.slice(2);
if (mode === "generate" && Object.hasOwn(RECORDS, name)) {
  const f = files(name);
  // A signed record is history: never overwritten.
  if (fs.existsSync(at(`${f.record}.sig`))) throw new Error(`${f.record} is signed; refusing to overwrite it`);
  const manifest = json(f.manifest);
  const extra = json(f.runs).runs;
  const transactions = [];
  for (const t of recorded(f.hashes)) transactions.push({ ...t, ...(await checked(manifest, extra, t)) });
  const record = {
    schema: "orbitra.web-evidence/1",
    generatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    generatedAtCommit: execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT }).toString().trim(),
    specDigest: sha(f.sums),
    configDigest: sha(f.manifest),
    contracts: manifest.contracts,
    transactions,
    limitations: LIMITATIONS[name] ?? [],
  };
  fs.writeFileSync(at(f.record), `${JSON.stringify(record, null, 2)}\n`);
  if (key) execFileSync("ssh-keygen", ["-Y", "sign", "-n", NS, "-f", key, at(f.record)], { stdio: "inherit" });
} else if (mode === "verify") {
  let failed = false;
  const fail = (record, why) => {
    failed = true;
    console.log(`${record}: FAILED, ${why}`);
  };
  for (const record of Object.keys(RECORDS)) {
    try {
      console.log(`${record}: OK, ${await verify(record)} transactions`);
    } catch (error) {
      fail(record, error.cause ? `${error.message}: ${error.cause.message}` : error.message);
    }
  }
  // The newest record must still describe the deployment in config/.
  if (sha(files(CURRENT).manifest) !== sha("config/testnet.manifest.json")) fail(CURRENT, "config/testnet.manifest.json changed since this record");
  process.exit(failed ? 1 : 0);
} else {
  console.error("usage: web-evidence.mjs generate <web-release|web-current> [signing-key] | verify");
  process.exit(2);
}
