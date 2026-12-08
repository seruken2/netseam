# @seruken/netseam

Zero-dependency pure-ESM **multi-cloud IPv4 CIDR / VLSM overlap solver**, usable cloud IP planner (AWS/Azure/GCP), and **Kubernetes NetworkPolicy `169.254.169.254/32` IMDS egress auditor**.

- Zero telemetry, zero runtime dependencies (runs identically in browser Web Workers and Node 18+)
- Interactive workbench: [seruken.io/tools/netseam](https://seruken.io/tools/netseam)

## Install & Usage

```bash
npx @seruken/netseam network-bundle.json --format sarif
```

```js
import { analyzeNetwork, parseIpv4Cidr, cidrsOverlap } from "@seruken/netseam";

const report = analyzeNetwork(jsonText);
console.log(report.score, report.findings);
```
