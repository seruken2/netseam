// @seruken/netseam — Zero-Dependency Browser-Local Cloud IPAM / CIDR Overlap & Kubernetes NetworkPolicy Analyzer
// Strictly pure ESM (zero node:* imports) for Web Worker & Node parity.

function ipToUint32(ip) {
  const parts = String(ip || "").trim().split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function uint32ToIp(u) {
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join(".");
}

export function parseIpv4Cidr(cidrStr) {
  const m = String(cidrStr || "").trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!m) return null;
  const ip = ipToUint32(m[1]);
  const prefix = Number(m[2]);
  if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const totalHosts = 2 ** (32 - prefix);
  return {
    cidr: `${uint32ToIp(network)}/${prefix}`,
    inputCidr: cidrStr.trim(),
    network,
    broadcast,
    prefix,
    mask: uint32ToIp(mask),
    firstIp: uint32ToIp(network),
    lastIp: uint32ToIp(broadcast),
    totalIps: totalHosts,
    usableAwsIps: prefix >= 31 ? 0 : Math.max(0, totalHosts - 5),
  };
}

export function cidrsOverlap(a, b) {
  if (!a || !b) return false;
  return a.network <= b.broadcast && b.network <= a.broadcast;
}

function computeLineRange(rawText, needle) {
  const lines = String(rawText || "").split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) {
      return { lineStart: i + 1, lineEnd: i + 1 };
    }
  }
  return { lineStart: 1, lineEnd: 1 };
}

function computeLineDiff(before, after) {
  const bLines = String(before || "").split("\n");
  const aLines = String(after || "").split("\n");
  const out = [];
  const maxL = Math.max(bLines.length, aLines.length);
  for (let i = 0; i < maxL; i += 1) {
    if (bLines[i] === aLines[i]) {
      if (aLines[i] !== undefined) out.push({ type: "ctx", text: aLines[i], line: i + 1 });
    } else {
      if (bLines[i] !== undefined) out.push({ type: "del", text: bLines[i], line: i + 1 });
      if (aLines[i] !== undefined) out.push({ type: "add", text: aLines[i], line: i + 1 });
    }
  }
  return out;
}

export const PRESETS = [
  {
    id: "cidr-overlap-imds",
    label: "Hub-Spoke CIDR Overlap + Open Egress",
    description: "Detects overlapping AWS/Azure VPC CIDRs, permissive 0.0.0.0/0 egress, and missing 169.254.169.254/32 IMDS deny.",
    content: JSON.stringify(
      {
        mode: "ipam-and-netpol",
        vpcs: [
          { id: "hub-prod", cloud: "AWS", cidr: "10.20.0.0/16" },
          { id: "spoke-ml-gpu", cloud: "AWS", cidr: "10.20.128.0/20" },
          { id: "azure-aks-west", cloud: "Azure", cidr: "10.30.0.0/16" },
          { id: "gke-autopilot", cloud: "GCP", cidr: "172.16.0.0/29" },
        ],
        networkPolicy: {
          name: "cua-worker-netpol",
          namespace: "cua-agents",
          podSelector: { app: "cua-desktop" },
          egress: [{ to: [{ ipBlock: { cidr: "0.0.0.0/0" } }] }],
        },
      },
      null,
      2
    ),
  },
  {
    id: "hardened-netpol",
    label: "Hardened Disjoint IPAM + IMDS Blocked",
    description: "Verified disjoint VPC/VNet allocations with strict IMDS 169.254.169.254/32 and RFC-1918 egress exceptions.",
    content: JSON.stringify(
      {
        mode: "ipam-and-netpol",
        vpcs: [
          { id: "hub-prod", cloud: "AWS", cidr: "10.20.0.0/16" },
          { id: "spoke-ml-gpu", cloud: "AWS", cidr: "10.24.0.0/16" },
          { id: "azure-aks-west", cloud: "Azure", cidr: "10.30.0.0/16" },
        ],
        networkPolicy: {
          name: "cua-worker-hardened",
          namespace: "cua-agents",
          podSelector: { app: "cua-desktop" },
          egress: [
            {
              to: [
                {
                  ipBlock: {
                    cidr: "0.0.0.0/0",
                    except: ["169.254.169.254/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],
                  },
                },
              ],
            },
          ],
        },
      },
      null,
      2
    ),
  },
];

export function analyzeNetwork(inputText = "") {
  const rawText = String(inputText || "");
  let doc = null;
  const findings = [];
  const passedChecks = [];
  const graphNodes = [];
  const graphEdges = [];

  try {
    doc = JSON.parse(rawText);
  } catch (err) {
    return {
      tool: "netseam",
      version: "0.1.0",
      valid: false,
      score: 0,
      summary: { critical: 1, high: 0, medium: 0, low: 0, passed: 0 },
      detectedFormat: "Invalid JSON",
      findings: [
        {
          id: "NET-PARSE",
          severity: "critical",
          title: "Invalid JSON syntax",
          description: err.message,
          exploit: "Malformed IPAM / NetworkPolicy bundles cannot be safely evaluated.",
          remediation: "Provide valid JSON or select a built-in netseam preset.",
          controls: ["YAML/JSON Integrity"],
          lineStart: 1,
          lineEnd: 1,
          resource: "Document",
        },
      ],
      passedChecks: [],
      graph: { kind: "network", nodes: [], edges: [] },
      hardenedConfig: PRESETS[1].content,
      diff: [],
      extras: { parsedCidrs: [] },
    };
  }

  const vpcs = Array.isArray(doc?.vpcs) ? doc.vpcs : Array.isArray(doc?.cidrs) ? doc.cidrs.map((c, i) => ({ id: `cidr-${i}`, cidr: c })) : [];
  const parsed = [];
  for (const v of vpcs) {
    const p = parseIpv4Cidr(v.cidr);
    if (!p) {
      findings.push({
        id: "NET-001",
        severity: "high",
        title: `Malformed IPv4 CIDR in ${v.id || "VPC"}`,
        description: `Unable to parse CIDR '${v.cidr}'.`,
        exploit: "Invalid CIDR masks break routing summarization and Transit Gateway attachments.",
        remediation: "Specify canonical dotted-quad IPv4/prefix notation (e.g. 10.24.0.0/16).",
        controls: ["RFC 4632"],
        ...computeLineRange(rawText, String(v.cidr || "")),
        resource: v.id || "VPC",
      });
      continue;
    }
    parsed.push({ ...v, ...p });
    graphNodes.push({
      id: `vpc_${v.id}`,
      label: v.id || p.cidr,
      sublabel: `${p.cidr} (${p.usableAwsIps} AWS IPs)`,
      zone: String(v.cloud || "cloud").toLowerCase(),
      status: "safe",
    });

    if (p.prefix > 28) {
      findings.push({
        id: "NET-002",
        severity: "medium",
        title: `Undersized subnet allocation ${p.cidr} (/${p.prefix})`,
        description: `${v.id} leaves only ${p.usableAwsIps} usable cloud IPs after reserving network/router/DNS/broadcast addresses.`,
        exploit: "Kubernetes ENI / pod IP exhaustion causes scheduling failures under autoscaling.",
        remediation: "Allocate /26 or larger prefixes per AZ/nodegroup for EKS/AKS/GKE workloads.",
        controls: ["EKS/GKE IPAM Best Practices"],
        ...computeLineRange(rawText, String(v.cidr)),
        resource: v.id || p.cidr,
      });
    }
  }

  // Pairwise N x N overlap analysis
  let hasOverlap = false;
  for (let i = 0; i < parsed.length; i += 1) {
    for (let j = i + 1; j < parsed.length; j += 1) {
      const a = parsed[i];
      const b = parsed[j];
      if (cidrsOverlap(a, b)) {
        hasOverlap = true;
        const nA = graphNodes.find((n) => n.id === `vpc_${a.id}`);
        const nB = graphNodes.find((n) => n.id === `vpc_${b.id}`);
        if (nA) nA.status = "danger";
        if (nB) nB.status = "danger";
        graphEdges.push({
          from: `vpc_${a.id}`,
          to: `vpc_${b.id}`,
          label: `CIDR COLLISION (${a.cidr} ∩ ${b.cidr})`,
          status: "danger",
          findingId: "NET-003",
        });
        findings.push({
          id: "NET-003",
          severity: "critical",
          title: `VPC/VNet CIDR Overlap: ${a.id} (${a.cidr}) ∩ ${b.id} (${b.cidr})`,
          description: `${a.id} and ${b.id} share overlapping address space [${a.firstIp}–${a.lastIp}] vs [${b.firstIp}–${b.lastIp}].`,
          exploit: "Transit Gateway, VPC peering, and hybrid DNS routing become non-deterministic or fail silently due to ambiguous longest-prefix match.",
          remediation: `Re-number ${b.id} into a non-overlapping RFC-1918 block (e.g. 10.24.0.0/16).`,
          controls: ["CIS Cloud Networking", "CWE-668"],
          ...computeLineRange(rawText, b.inputCidr),
          resource: `${a.id} <-> ${b.id}`,
        });
      }
    }
  }
  if (parsed.length >= 2 && !hasOverlap) {
    passedChecks.push({
      id: "NET-PASS-IPAM",
      title: `Disjoint multi-cloud IPAM across ${parsed.length} networks`,
      detail: "Zero overlapping CIDR ranges found in pairwise intersection check.",
    });
  }

  // Kubernetes NetworkPolicy & IMDS check
  const netpol = doc?.networkPolicy;
  if (netpol) {
    const npId = `np_${netpol.name || "policy"}`;
    const imdsId = "imds_endpoint";
    let imdsExposed = false;
    const egressList = Array.isArray(netpol.egress) ? netpol.egress : [];
    for (const rule of egressList) {
      for (const target of rule.to || []) {
        const cidr = target?.ipBlock?.cidr;
        const except = Array.isArray(target?.ipBlock?.except) ? target.ipBlock.except : [];
        if (cidr === "0.0.0.0/0") {
          const blocksImds = except.includes("169.254.169.254/32") || except.includes("169.254.0.0/16");
          const blocksCgnat = except.some((x) => x.startsWith("100.64."));
          if (!blocksImds) {
            imdsExposed = true;
            findings.push({
              id: "NET-004",
              severity: "critical",
              title: "Kubernetes NetworkPolicy 0.0.0.0/0 egress reaches IMDS 169.254.169.254/32",
              description: `${netpol.name} allows 0.0.0.0/0 egress without excluding 169.254.169.254/32 link-local metadata.`,
              exploit: "Compromised agent or vLLM pods curl 169.254.169.254 to steal node IAM/Managed Identity/GCE credentials.",
              remediation: 'Add except: ["169.254.169.254/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"] to ipBlock.',
              controls: ["NSA K8s Hardening", "MITRE ATT&CK T1552.005"],
              ...computeLineRange(rawText, "0.0.0.0/0"),
              resource: netpol.name || "NetworkPolicy",
            });
          } else {
            passedChecks.push({
              id: "NET-PASS-IMDS",
              title: "Link-local IMDS (169.254.169.254/32) explicitly blocked in egress except[]",
              detail: `${netpol.name} prevents pod-to-IMDS credential theft.`,
            });
          }
          if (!blocksCgnat) {
            findings.push({
              id: "NET-005",
              severity: "medium",
              title: "RFC-6598 CGNAT (100.64.0.0/10) not excluded from wide egress",
              description: "Tailscale/overlay or cloud CGNAT pod networks remain reachable via 0.0.0.0/0.",
              exploit: "Egress traffic may traverse overlay meshes bypassing perimeter firewalls.",
              remediation: 'Exclude "100.64.0.0/10" inside ipBlock.except[].',
              controls: ["RFC 6598"],
              ...computeLineRange(rawText, "0.0.0.0/0"),
              resource: netpol.name || "NetworkPolicy",
            });
          }
        }
      }
    }
    graphNodes.push({
      id: npId,
      label: netpol.name || "NetworkPolicy",
      sublabel: `ns/${netpol.namespace || "default"}`,
      zone: "kubernetes",
      status: imdsExposed ? "danger" : "safe",
    });
    graphNodes.push({
      id: imdsId,
      label: "IMDS 169.254.169.254",
      sublabel: "Node IAM Credential Endpoint",
      zone: "egress",
      status: imdsExposed ? "danger" : "safe",
    });
    graphEdges.push({
      from: npId,
      to: imdsId,
      label: imdsExposed ? "EXPOSED 0.0.0.0/0" : "BLOCKED /32",
      status: imdsExposed ? "danger" : "safe",
      findingId: imdsExposed ? "NET-004" : undefined,
    });
  }

  const weights = { critical: 40, high: 25, medium: 12, low: 5 };
  const score = Math.max(0, 100 - findings.reduce((acc, f) => acc + (weights[f.severity] || 5), 0));
  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    passed: passedChecks.length,
  };

  const hardenedObj = JSON.parse(JSON.stringify(doc));
  if (Array.isArray(hardenedObj.vpcs) && hasOverlap && parsed.length >= 2) {
    hardenedObj.vpcs = hardenedObj.vpcs.map((v, idx) =>
      idx === 1 ? { ...v, cidr: "10.24.0.0/16" } : v
    );
  }
  if (hardenedObj.networkPolicy?.egress) {
    hardenedObj.networkPolicy.egress = hardenedObj.networkPolicy.egress.map((r) => ({
      ...r,
      to: (r.to || []).map((t) =>
        t?.ipBlock?.cidr === "0.0.0.0/0"
          ? {
              ipBlock: {
                cidr: "0.0.0.0/0",
                except: ["169.254.169.254/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],
              },
            }
          : t
      ),
    }));
  }
  const hardenedConfig = JSON.stringify(hardenedObj, null, 2);

  return {
    tool: "netseam",
    version: "0.1.0",
    valid: true,
    score,
    summary,
    detectedFormat: "Multi-Cloud IPAM + Kubernetes NetworkPolicy JSON",
    findings,
    passedChecks,
    graph: { kind: "network", nodes: graphNodes, edges: graphEdges },
    hardenedConfig,
    diff: computeLineDiff(rawText, hardenedConfig),
    extras: { parsedCidrs: parsed },
  };
}

export function toSarif(result, uri = "network-bundle.json") {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "netseam", version: result.version || "0.1.0", informationUri: "https://seruken.io/tools/netseam" } },
        results: (result.findings || []).map((f) => ({
          ruleId: f.id,
          level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
          message: { text: `${f.title}: ${f.description}` },
          locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.lineStart || 1 } } }],
        })),
      },
    ],
  };
}

export function toMarkdown(result) {
  return [
    `## netseam Cloud IPAM & NetworkPolicy Audit`,
    `- **Posture Score:** ${result.score}/100`,
    `- **Findings:** ${(result.findings || []).length}`,
    ...(result.findings || []).map((f) => `- **[${f.severity.toUpperCase()}] ${f.id}:** ${f.title}`),
  ].join("\n");
}

export const DLP_CLASSIFICATION_LEVELS = ["Public", "Internal", "Confidential", "Restricted"];

const PRIVATE_NET_BLOCKS = [
  parseIpv4Cidr("127.0.0.0/8"),
  parseIpv4Cidr("10.0.0.0/8"),
  parseIpv4Cidr("172.16.0.0/12"),
  parseIpv4Cidr("192.168.0.0/16"),
  parseIpv4Cidr("169.254.0.0/16"),
  parseIpv4Cidr("100.64.0.0/10"),
  parseIpv4Cidr("0.0.0.0/8"),
];

function classificationRank(level) {
  const idx = DLP_CLASSIFICATION_LEVELS.indexOf(level);
  return idx === -1 ? 1 : idx;
}

function hostAllowed(hostname, allowlist) {
  const lower = String(hostname || "").toLowerCase();
  for (const rawRule of allowlist || []) {
    const rule = String(rawRule || "").trim().toLowerCase();
    if (!rule || rule === "*") continue;
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(1);
      if (lower.endsWith(suffix) && lower.length > suffix.length) return true;
    } else if (lower === rule) {
      return true;
    }
  }
  return false;
}

export function evaluateDestinationPolicy({
  url,
  classification = "Internal",
  allowedDestinations = [],
  maxClassificationByDestination = {},
  cidrBundle = null,
} = {}) {
  const findings = [];
  let parsed = null;
  try {
    parsed = new URL(String(url || "").trim());
  } catch {
    return {
      decision: "BLOCK",
      reasonCode: "NET-DEST-INVALID-URL",
      origin: null,
      hostname: null,
      classification,
      checks: { protocolSafe: false, publicIpSafe: false, allowlistMatch: false, classificationPermitted: false },
      findings: [{ id: "NET-DLP-001", severity: "critical", title: "Malformed destination URL" }],
    };
  }

  const protocolSafe = parsed.protocol === "https:" || parsed.protocol === "http:";
  const hasUserinfo = Boolean(parsed.username || parsed.password);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const hasMixedScriptOrPunycode = hostname.includes("xn--") || /[^\x20-\x7e]/.test(hostname);

  const ipParsed = parseIpv4Cidr(`${hostname}/32`);
  const isPrivateOrMetadataIp = ipParsed ? PRIVATE_NET_BLOCKS.some((blk) => cidrsOverlap(ipParsed, blk)) : false;
  const isLoopbackName = hostname === "localhost" || hostname.endsWith(".localhost");

  if (!protocolSafe || hasUserinfo) {
    findings.push({
      id: "NET-DLP-002",
      severity: "critical",
      title: "Unsafe protocol or embedded URL credentials",
    });
  }
  if (hasMixedScriptOrPunycode) {
    findings.push({
      id: "NET-DLP-003",
      severity: "critical",
      title: "IDNA punycode or non-ASCII homograph destination rejected",
    });
  }
  if (isPrivateOrMetadataIp || isLoopbackName) {
    findings.push({
      id: "NET-DLP-004",
      severity: "critical",
      title: `SSRF / IMDS / RFC-1918 destination '${hostname}' blocked`,
    });
  }

  const allowlistMatch = Array.isArray(allowedDestinations) && allowedDestinations.length > 0
    ? hostAllowed(hostname, allowedDestinations)
    : false;
  if (!allowlistMatch) {
    findings.push({
      id: "NET-DLP-005",
      severity: "high",
      title: `Destination '${hostname}' is not on the explicit allowlist`,
    });
  }

  const explicitCeiling =
    maxClassificationByDestination[hostname] ??
    maxClassificationByDestination[parsed.origin] ??
    (allowlistMatch ? "Confidential" : "Public");
  const classificationPermitted = classificationRank(classification) <= classificationRank(explicitCeiling);
  if (!classificationPermitted) {
    findings.push({
      id: "NET-DLP-006",
      severity: "critical",
      title: `Data classification '${classification}' exceeds destination ceiling '${explicitCeiling}'`,
    });
  }

  if (cidrBundle) {
    const bundleAudit = analyzeNetwork(typeof cidrBundle === "string" ? cidrBundle : JSON.stringify(cidrBundle));
    if (bundleAudit.summary.critical > 0) {
      findings.push({
        id: "NET-DLP-007",
        severity: "critical",
        title: "Associated Kubernetes/VPC network bundle has critical IMDS/CIDR exposure",
      });
    }
  }

  const blocked = findings.length > 0;
  return {
    decision: blocked ? "BLOCK" : "ALLOW",
    reasonCode: blocked ? findings[0].id : "NET-DEST-ALLOWED",
    origin: parsed.origin,
    hostname,
    classification,
    checks: {
      protocolSafe: protocolSafe && !hasUserinfo && !hasMixedScriptOrPunycode,
      publicIpSafe: !isPrivateOrMetadataIp && !isLoopbackName,
      allowlistMatch,
      classificationPermitted,
    },
    findings,
  };
}
