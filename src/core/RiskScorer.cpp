#include "cloudguard/core/RiskScorer.h"

#include "cloudguard/core/AssetInventory.h"

#include <algorithm>

namespace cloudguard {

static int criticalityWeight(const std::string& value) {
    if (value == "critical") return 10;
    if (value == "high") return 7;
    if (value == "medium") return 3;
    return 0;
}

void RiskScorer::score(Finding& finding) const {
    int score = catalog_.baseScore(finding.ruleId);
    finding.scoreFactors.push_back("base_score:" + std::to_string(score));

    if (finding.exposureStatus == "exposed_rule_only") {
        score -= 35;
        finding.penalties.push_back("exposed_rule_only:-35");
    } else if (finding.exposureStatus == "attached_but_private") {
        score -= 20;
        finding.penalties.push_back("attached_but_private:-20");
    } else if (finding.exposureStatus == "internet_reachable") {
        score += 8;
        finding.scoreFactors.push_back("internet_reachable:+8");
    } else if (finding.exposureStatus == "internet_reachable_sensitive_asset") {
        score += 14;
        finding.scoreFactors.push_back("internet_reachable_sensitive_asset:+14");
    }

    if (finding.confidence >= 0.9) {
        score += 6;
        finding.scoreFactors.push_back("high_confidence:+6");
    } else if (finding.confidence < 0.5) {
        score -= 10;
        finding.penalties.push_back("low_confidence:-10");
    }

    const auto sensitivity = finding.structuredEvidence["asset_sensitivity"];
    if (sensitivity == "restricted" || sensitivity == "confidential" || sensitivity == "critical") {
        score += 10;
        finding.scoreFactors.push_back("sensitive_asset:+10");
    }
    const int criticality = criticalityWeight(finding.structuredEvidence["asset_criticality"]);
    if (criticality > 0) {
        score += criticality;
        finding.scoreFactors.push_back("asset_criticality:+" + std::to_string(criticality));
    }

    if (finding.structuredEvidence["environment"] == "prod" || finding.structuredEvidence["environment"] == "production") {
        score += 6;
        finding.scoreFactors.push_back("production_environment:+6");
    }
    if (finding.ruleId == "CG-NET-001" || finding.ruleId == "CG-NET-002") {
        score += 5;
        finding.scoreFactors.push_back("admin_service_exploitability:+5");
    }
    if (finding.ruleId == "CG-NET-003") {
        score += 8;
        finding.scoreFactors.push_back("database_service_exploitability:+8");
    }

    const auto matched = finding.evidence["matched_cidr"];
    if (!matched.empty()) {
        const int prefix = cidrPrefixLength(matched);
        if (prefix == 0) {
            score += 8;
            finding.scoreFactors.push_back("cidr_anywhere:+8");
        } else if (prefix <= 1) {
            score += 6;
            finding.scoreFactors.push_back("very_broad_cidr:+6");
        } else if (prefix <= catalog_.riskyCidrMaxPrefixLength()) {
            score += 4;
            finding.scoreFactors.push_back("broad_cidr:+4");
        }
        if (catalog_.isAllowedAdminCidr(matched)) {
            score -= 25;
            finding.penalties.push_back("allowed_admin_cidr:-25");
        }
    }

    if (finding.structuredEvidence["has_public_route"] == "true") {
        score += 4;
        finding.scoreFactors.push_back("public_route:+4");
    }
    if (finding.structuredEvidence["has_public_ip"] == "true") {
        score += 4;
        finding.scoreFactors.push_back("public_ip:+4");
    }
    if (finding.structuredEvidence["internet_facing_lb"] == "true") {
        score += 3;
        finding.scoreFactors.push_back("internet_facing_load_balancer:+3");
    }

    if (catalog_.suppressionFor(finding.fingerprint)) {
        finding.evidence["suppressed"] = "true";
        finding.suppressionApplied = true;
        score -= 40;
        finding.penalties.push_back("active_suppression:-40");
    }

    finding.score = std::max(0, std::min(100, score));
    if (finding.score >= catalog_.severityThreshold("critical")) finding.severity = "critical";
    else if (finding.score >= catalog_.severityThreshold("high")) finding.severity = "high";
    else if (finding.score >= catalog_.severityThreshold("medium")) finding.severity = "medium";
    else finding.severity = "low";
}

RiskScorer::RiskScorer(const RuleCatalog& catalog) : catalog_(catalog) {}

} // namespace cloudguard
