#!/usr/bin/env node
import fs from "node:fs";
import process from "node:process";
import { analyzeNetwork, toMarkdown, toSarif } from "../src/index.js";

function printHelp() {
  console.log(`netseam v0.1.0 — Multi-Cloud IPAM CIDR Overlap & K8s NetworkPolicy IMDS Auditor

Usage:
  netseam <file.json | -> [options]

Options:
  --format <text|json|sarif|markdown>  Output format (default: text)
  --fail-on <critical|high|medium|low> Exit non-zero threshold (default: high)
  --help                               Show this help
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let target = null;
let format = "text";
let failOn = "high";
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--format" && args[i + 1]) format = args[++i];
  else if (a === "--fail-on" && args[i + 1]) failOn = args[++i];
  else if (!a.startsWith("-") || a === "-") target = a;
}

const raw = !target || target === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(target, "utf8");
const result = analyzeNetwork(raw);
if (!result.valid) {
  console.error(`Error: ${result.parseError}`);
  process.exit(2);
}

if (format === "json") console.log(JSON.stringify(result, null, 2));
else if (format === "sarif") console.log(JSON.stringify(toSarif(result, target || "network.json"), null, 2));
else if (format === "markdown") console.log(toMarkdown(result));
else {
  console.log(`netseam · Score ${result.score}/100 · CIDRs: ${result.extras?.parsedCidrs?.length || 0}`);
  for (const f of result.findings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.id}: ${f.title}`);
  }
}

const ranks = { critical: 4, high: 3, medium: 2, low: 1, none: 99 };
const threshold = ranks[failOn] || 3;
process.exit(result.findings.some((f) => (ranks[f.severity] || 0) >= threshold) ? 1 : 0);
