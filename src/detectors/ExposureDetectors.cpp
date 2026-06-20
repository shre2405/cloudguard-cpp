#include "cloudguard/detectors/Detector.h"

#include "cloudguard/core/ReachabilityAnalyzer.h"

#include <sstream>

namespace cloudguard {

static std::string fingerprintFor(const std::string& ruleId, const ReachabilityPath& path, int port) {
    return ruleId + "|" + path.assetType + "|" + path.assetId + "|" + path.matchedCidr + "|" + std::to_string(port);
}

static Finding makeExposureFinding(const std::string& ruleId,
                                   const std::string& title,
                                   const SecurityGroup& group,
                                   const SecurityGroupRule& rule,
                                   const ReachabilityPath& path,
                                   int port,
                                   const std::string& service) {
    Finding finding;
    finding.id = ruleId + "-" + (path.assetId.empty() ? group.id : path.assetId) + "-" + rule.id + "-" + std::to_string(port);
    finding.ruleId = ruleId;
    finding.title = title;
    finding.resourceType = path.assetType.empty() ? "security_group" : path.assetType;
    finding.resourceId = path.assetId.empty() ? group.id : path.assetId;
    finding.provider = group.context.provider;
    finding.accountId = group.context.accountId;
    finding.subscriptionId = group.context.subscriptionId;
    finding.region = group.context.region;
    finding.affectedAssetName = path.assetName;
    finding.affectedAssetId = path.assetId;
    finding.exposureStatus = toString(path.status);
    finding.confidence = path.confidence;
    finding.fingerprint = fingerprintFor(ruleId, path, port);
    finding.relatedResources = path.relatedResources;
    finding.complianceMapping = {"CIS-Cloud-Networking", "NIST-800-53-AC-4", "NIST-800-53-SC-7"};
    std::ostringstream description;
    description << "Security group " << group.id << " permits " << service << " on TCP/" << port
                << " from " << path.matchedCidr << "; exposure status is " << finding.exposureStatus << ".";
    finding.description = description.str();
    finding.evidence = {
        {"security_group_id", group.id},
        {"security_group_name", group.name},
        {"rule_id", rule.id},
        {"protocol", rule.ports.protocol},
        {"port", std::to_string(port)},
        {"matched_cidr", path.matchedCidr},
        {"cidr_prefix_length", std::to_string(path.cidrPrefixLength)},
        {"exposure_status", finding.exposureStatus}
    };
    finding.structuredEvidence = {
        {"asset_type", path.assetType},
        {"asset_id", path.assetId},
        {"eni_id", path.eniId},
        {"subnet_id", path.subnetId},
        {"route_table_id", path.routeTableId},
        {"load_balancer_id", path.loadBalancerId},
        {"target_group_id", path.targetGroupId},
        {"has_public_ip", path.hasPublicIp ? "true" : "false"},
        {"has_public_route", path.hasPublicRoute ? "true" : "false"},
        {"internet_facing_lb", path.hasInternetFacingLoadBalancer ? "true" : "false"},
        {"asset_sensitivity", path.assetSensitivity},
        {"asset_criticality", path.assetCriticality},
        {"environment", path.environment}
    };
    finding.remediation = "Restrict public ingress, remove direct public addressing where possible, and route administrative access through controlled private access paths.";
    finding.remediations = {
        "Restrict source CIDRs to approved administrative or application edge networks.",
        "Remove direct public IP assignment from private-tier assets.",
        "Use private connectivity, bastions, session management, or internal load balancers for sensitive services."
    };
    finding.firstSeen = "local-scan";
    return finding;
}

class PublicPortDetector final : public Detector {
public:
    PublicPortDetector(std::string ruleId, std::string title, std::vector<int> defaultPorts, std::string service)
        : ruleId_(std::move(ruleId)), title_(std::move(title)), defaultPorts_(std::move(defaultPorts)), service_(std::move(service)) {}

    std::string id() const override { return ruleId_; }

    std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const override {
        std::vector<Finding> findings;
        if (!catalog.enabled(ruleId_)) return findings;
        ReachabilityAnalyzer reachability(inventory, catalog);
        const auto ports = portsFor(catalog);
        for (const auto& group : inventory.config().securityGroups) {
            for (const auto& rule : group.inbound) {
                for (int port : ports) {
                    for (const auto& path : reachability.pathsForRule(group, rule, port)) {
                        findings.push_back(makeExposureFinding(ruleId_, title_, group, rule, path, port, service_));
                    }
                }
            }
        }
        return findings;
    }

private:
    std::vector<int> portsFor(const RuleCatalog& catalog) const {
        if (ruleId_ == "CG-NET-003") return catalog.databasePorts();
        if (ruleId_ == "CG-NET-001") return std::vector<int>{22};
        if (ruleId_ == "CG-NET-002") return std::vector<int>{3389};
        return defaultPorts_;
    }

    std::string ruleId_;
    std::string title_;
    std::vector<int> defaultPorts_;
    std::string service_;
};

class OverlyPermissiveInboundDetector final : public Detector {
public:
    std::string id() const override { return "CG-NET-004"; }

    std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const override {
        std::vector<Finding> findings;
        if (!catalog.enabled(id())) return findings;
        ReachabilityAnalyzer reachability(inventory, catalog);
        for (const auto& group : inventory.config().securityGroups) {
            for (const auto& rule : group.inbound) {
                if (!isAllPorts(rule)) continue;
                for (const auto& path : reachability.pathsForRule(group, rule, 22)) {
                    auto finding = makeExposureFinding(id(), "Overly permissive inbound rule", group, rule, path, 0, "all TCP services");
                    finding.description = "Security group allows all inbound ports from a broad public CIDR; exposure status is " + finding.exposureStatus + ".";
                    findings.push_back(std::move(finding));
                }
            }
        }
        return findings;
    }
};

std::vector<std::unique_ptr<Detector>> exposureDetectors() {
    std::vector<std::unique_ptr<Detector>> detectors;
    detectors.push_back(std::make_unique<PublicPortDetector>("CG-NET-001", "Public SSH exposure", std::vector<int>{22}, "SSH"));
    detectors.push_back(std::make_unique<PublicPortDetector>("CG-NET-002", "Public RDP exposure", std::vector<int>{3389}, "RDP"));
    detectors.push_back(std::make_unique<PublicPortDetector>("CG-NET-003", "Public database exposure", std::vector<int>{5432}, "database service"));
    detectors.push_back(std::make_unique<OverlyPermissiveInboundDetector>());
    return detectors;
}

} // namespace cloudguard
