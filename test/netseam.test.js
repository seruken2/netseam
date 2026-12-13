import assert from "node:assert/strict";
import test from "node:test";
import {
  PRESETS,
  analyzeNetwork,
  cidrsOverlap,
  evaluateDestinationPolicy,
  parseIpv4Cidr,
  toSarif,
} from "../src/index.js";

test("parseIpv4Cidr and cidrsOverlap compute accurate subnet math", () => {
  const a = parseIpv4Cidr("10.20.0.0/16");
  const b = parseIpv4Cidr("10.20.128.0/20");
  const c = parseIpv4Cidr("10.24.0.0/16");
  assert.equal(cidrsOverlap(a, b), true);
  assert.equal(cidrsOverlap(a, c), false);
  assert.equal(a.usableAwsIps, 65531);
});

test("analyzeNetwork detects CIDR collision + IMDS egress exposure and passes hardened preset", () => {
  const vuln = analyzeNetwork(PRESETS[0].content);
  assert.ok(vuln.findings.some((f) => f.id === "NET-003"));
  assert.ok(vuln.findings.some((f) => f.id === "NET-004"));
  const sarif = toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");

  const clean = analyzeNetwork(PRESETS[1].content);
  assert.equal(clean.findings.length, 0);
  assert.equal(clean.score, 100);
});

test("evaluateDestinationPolicy blocks IMDS SSRF, unallowlisted hosts, and DLP classification breaches", () => {
  const imds = evaluateDestinationPolicy({
    url: "http://169.254.169.254/latest/meta-data/",
    classification: "Public",
    allowedDestinations: ["169.254.169.254"],
  });
  assert.equal(imds.decision, "BLOCK");
  assert.equal(imds.checks.publicIpSafe, false);

  const dlpBlocked = evaluateDestinationPolicy({
    url: "https://erp.example.com/export",
    classification: "Restricted",
    allowedDestinations: ["erp.example.com"],
    maxClassificationByDestination: { "erp.example.com": "Confidential" },
  });
  assert.equal(dlpBlocked.decision, "BLOCK");
  assert.equal(dlpBlocked.checks.classificationPermitted, false);

  const allowed = evaluateDestinationPolicy({
    url: "https://erp.example.com/api/suppliers",
    classification: "Confidential",
    allowedDestinations: ["erp.example.com"],
    maxClassificationByDestination: { "erp.example.com": "Confidential" },
  });
  assert.equal(allowed.decision, "ALLOW");
});
