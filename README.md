# CloudGuard-Cpp

CloudGuard-Cpp is a local Cloud Network Security Posture Analyzer written in C++17. It reads exported or simulated cloud network configuration JSON and produces reachability-aware exposure findings. It does not connect to AWS, Azure, or any live cloud API.

Version 2 upgrades the project from a rule checker into a local exposure analyzer. A public security group rule is no longer treated the same as an actually reachable cloud asset.

## Why Reachability Matters

Security teams get noisy results when tools flag every `0.0.0.0/0` rule as critical. CloudGuard-Cpp v2 classifies exposure status:

- `exposed_rule_only`: public rule exists, but no attached asset path was found
- `attached_but_private`: rule is attached, but the asset lacks a confirmed public path
- `internet_reachable`: public ingress, attached asset, public IP or internet-facing load balancer path, and public route
- `internet_reachable_sensitive_asset`: reachable path plus sensitive or critical asset context

## Reachability Model

```mermaid
flowchart LR
    A["Asset"] --> N["NIC / ENI"]
    N --> S["Security Group / NSG"]
    N --> Sub["Subnet"]
    Sub --> RT["Route Table Association"]
    RT --> IGW["Internet Gateway"]
    RT --> NAT["NAT Gateway"]
    A --> LB["Load Balancer Target Group"]
    LB --> L["Listener Port"]
    LB --> Edge["Internet-facing Load Balancer"]
```

## V2 Architecture

- Ingestion layer parses the five required local JSON files.
- Malformed JSON files are quarantined.
- Schema validation records parsed-but-invalid resources as dropped resources.
- Normalizer converts flexible cloud exports into C++ resource models.
- Asset inventory indexes security groups, subnets, route tables, NICs, instances, and load balancers.
- Reachability analyzer classifies asset paths.
- Rule catalog configures ports, CIDR breadth, allowlists, sensitivity tags, thresholds, and suppressions.
- Detectors emit exposure findings using reachability status.
- Contextual scorer weighs reachability, sensitivity, criticality, environment, exploitability, CIDR breadth, confidence, allowlists, and suppressions.
- JSON report writer emits security-team-ready evidence.

## Input Files

Point the tool at a directory containing:

- `security_groups.json`
- `route_tables.json`
- `subnets.json`
- `instances.json`
- `load_balancers.json`

Supported v2 fields include provider, account/subscription, region, VPC/VNet, route table associations, NIC/ENI IDs, NSG/NACL IDs, public/private IPs, IPv6 addresses, internet/NAT gateway IDs, load balancer listeners, target groups, environment, criticality, sensitivity, and tags.

## Build and Test

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Run

```bash
./build/cloudguard --input examples --rules examples/rules.json --output build/cloudguard-report.json --quarantine build/quarantine
```

On Windows with a multi-config generator, the executable may be under `build/Debug/cloudguard.exe` or `build/Release/cloudguard.exe`.

Exit codes:

- `0`: no findings
- `2`: findings were produced
- `1`: execution error

## Configurable Rule Catalog

`examples/rules.json` configures:

- sensitive ports
- admin ports
- database ports
- risky CIDR thresholds
- allowed admin CIDRs
- sensitivity tag keys and values
- suppressions with expiration metadata
- severity thresholds
- per-rule enablement and base score

## Example Finding

```json
{
  "rule_id": "CG-NET-003",
  "title": "Public database exposure",
  "severity": "critical",
  "exposure_status": "internet_reachable_sensitive_asset",
  "affected_asset_name": "payments-db-01",
  "structured_evidence": {
    "subnet_id": "subnet-public-a",
    "route_table_id": "rt-public",
    "has_public_ip": "true",
    "has_public_route": "true",
    "asset_sensitivity": "restricted",
    "asset_criticality": "critical"
  }
}
```

## Report Fields

The v2 report includes:

- provider, account ID, subscription ID, and region
- affected asset name and ID
- related resources
- exposure status
- confidence
- fingerprint
- compliance mapping
- first seen marker
- structured evidence
- remediation
- rejected malformed configs
- invalid parsed resources and dropped resource counts

## Tests

CTest covers:

- unattached public security group is not critical
- private subnet with public security group is not internet reachable
- public subnet plus public IP plus public security group is reachable
- sensitive database in a public path is critical
- normal public web load balancer does not trigger admin/database exposure
- broad CIDR detection
- malformed resource schema rejection
- rule override behavior
- report schema snapshot

## Limitations

- No live AWS/Azure API connections yet
- No Terraform parser
- No dashboard or database
- NICs are modeled, but not yet loaded from a dedicated `network_interfaces.json` export
- Load balancer reachability is heuristic and does not fully validate listener security groups, target port, health, or backend service exposure
- CIDR logic is intentionally simplified for a local prototype and should be replaced with a full IP network library for production
- NACL/NSG semantics are modeled as fields but not deeply evaluated yet

## Project Layout

- `CMakeLists.txt`: C++17 build, warnings-as-errors, tests
- `include/cloudguard/core/Models.h`: v2 cloud and finding models
- `src/core/ConfigIngestor.cpp`: file ingestion and malformed JSON quarantine
- `src/core/ConfigValidator.cpp`: parsed resource validation helpers
- `src/core/Normalizer.cpp`: local JSON export normalization and dropped-resource reporting
- `src/core/AssetInventory.cpp`: indexed resource inventory and CIDR helpers
- `src/core/ReachabilityAnalyzer.cpp`: asset path classification
- `src/core/RuleCatalog.cpp`: configurable rules, ports, CIDRs, suppressions, thresholds
- `src/core/RiskScorer.cpp`: contextual risk scoring
- `src/core/JsonReportWriter.cpp`: v2 JSON report generation
- `src/detectors/ExposureDetectors.cpp`: SSH, RDP, database, permissive ingress detectors
- `src/detectors/NetworkDetectors.cpp`: sensitive asset, route table, segmentation detectors
- `src/app/main.cpp`: CLI
- `tests/cloudguard_tests.cpp`: explicit v2 unit tests
- `examples/`: v2 sample configs and rule catalog
- `examples/cloudguard-report-sample.json`: committed sample v2 findings report
- `docs/report_schema.json`: JSON schema for the v2 report structure
- `.github/workflows/ci.yml`: Debug/Release CI matrix
