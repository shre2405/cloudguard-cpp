#include "cloudguard/detectors/Detector.h"

#include "cloudguard/core/ReachabilityAnalyzer.h"

#include <algorithm>

namespace cloudguard {

std::vector<std::unique_ptr<Detector>> exposureDetectors();

static bool configuredSensitive(const RuleCatalog& catalog, const Instance& instance) {
    if (instance.sensitivity == "restricted" || instance.sensitivity == "confidential" || instance.sensitivity == "critical") return true;
    if (instance.criticality == "critical") return true;
    for (const auto& tag : instance.tags) {
        if (catalog.isSensitiveTag(tag.first, tag.second)) return true;
    }
    return false;
}

static Finding makeNetworkFinding(const std::string& ruleId,
                                  const std::string& title,
                                  const std::string& resourceType,
                                  const std::string& resourceId,
                                  const ReachabilityPath& path,
                                  std::string description) {
    Finding finding;
    finding.id = ruleId + "-" + resourceId;
    finding.ruleId = ruleId;
    finding.title = title;
    finding.resourceType = resourceType;
    finding.resourceId = resourceId;
    finding.provider = path.provider;
    finding.accountId = path.accountId;
    finding.subscriptionId = path.subscriptionId;
    finding.region = path.region;
    finding.affectedAssetId = path.assetId;
    finding.affectedAssetName = path.assetName;
    finding.exposureStatus = toString(path.status);
    finding.confidence = path.confidence;
    finding.fingerprint = ruleId + "|" + resourceType + "|" + resourceId + "|" + path.assetId;
    finding.relatedResources = path.relatedResources;
    finding.description = std::move(description);
    finding.complianceMapping = {"CIS-Cloud-Networking", "NIST-800-53-SC-7"};
    finding.evidence = {
        {"asset_id", path.assetId},
        {"asset_type", path.assetType},
        {"subnet_id", path.subnetId},
        {"route_table_id", path.routeTableId},
        {"exposure_status", finding.exposureStatus}
    };
    finding.structuredEvidence = {
        {"has_public_ip", path.hasPublicIp ? "true" : "false"},
        {"has_public_route", path.hasPublicRoute ? "true" : "false"},
        {"internet_facing_lb", path.hasInternetFacingLoadBalancer ? "true" : "false"},
        {"asset_sensitivity", path.assetSensitivity},
        {"asset_criticality", path.assetCriticality},
        {"environment", path.environment}
    };
    finding.remediation = "Separate sensitive/private-tier assets from public reachability and enforce least-privilege network paths.";
    finding.remediations = {
        "Move sensitive workloads to private subnets.",
        "Use internal load balancers or private endpoints for private-tier services.",
        "Review route table associations and public IP assignments."
    };
    finding.firstSeen = "local-scan";
    return finding;
}

class InternetFacingSensitiveAssetDetector final : public Detector {
public:
    std::string id() const override { return "CG-NET-005"; }

    std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const override {
        std::vector<Finding> findings;
        if (!catalog.enabled(id())) return findings;
        ReachabilityAnalyzer reachability(inventory, catalog);
        for (const auto& path : reachability.sensitiveAssetPaths()) {
            if (path.status == ExposureStatus::InternetReachableSensitiveAsset) {
                findings.push_back(makeNetworkFinding(
                    id(), "Internet-facing sensitive asset", path.assetType, path.assetId, path,
                    "Sensitive asset has a confirmed public ingress path through public IP or internet-facing load balancer."));
            }
        }
        return findings;
    }
};

class RiskyRouteTableDetector final : public Detector {
public:
    std::string id() const override { return "CG-NET-006"; }

    std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const override {
        std::vector<Finding> findings;
        if (!catalog.enabled(id())) return findings;
        for (const auto& table : inventory.config().routeTables) {
            const bool publicRoute = std::any_of(table.routes.begin(), table.routes.end(), [](const Route& route) {
                return isPublicCidr(route.destinationCidr) && isInternetGatewayTarget(route.target + route.internetGatewayId);
            });
            if (!publicRoute) continue;
            for (const auto& subnet : inventory.config().subnets) {
                const bool associated = subnet.routeTableId == table.id ||
                    std::find(table.associatedSubnetIds.begin(), table.associatedSubnetIds.end(), subnet.id) != table.associatedSubnetIds.end();
                if (!associated) continue;
                for (const auto* instance : inventory.instancesInSubnet(subnet.id)) {
                    const bool privateTier = instance->environment == "prod" || configuredSensitive(catalog, *instance);
                    if (privateTier) {
                        ReachabilityPath path;
                        path.assetId = instance->id;
                        path.assetName = instance->name;
                        path.assetType = "instance";
                        path.provider = table.context.provider;
                        path.accountId = table.context.accountId;
                        path.subscriptionId = table.context.subscriptionId;
                        path.region = table.context.region;
                        path.subnetId = subnet.id;
                        path.routeTableId = table.id;
                        path.status = ExposureStatus::AttachedButPrivate;
                        path.sensitive = configuredSensitive(catalog, *instance);
                        path.assetSensitivity = instance->sensitivity;
                        path.assetCriticality = instance->criticality;
                        path.environment = instance->environment;
                        path.confidence = 0.7;
                        path.relatedResources = {table.id, subnet.id, instance->id};
                        findings.push_back(makeNetworkFinding(
                            id(), "Risky route table", "route_table", table.id, path,
                            "Public default route is associated with a subnet containing sensitive or private-tier assets."));
                    }
                }
            }
        }
        return findings;
    }
};

class MissingSegmentationDetector final : public Detector {
public:
    std::string id() const override { return "CG-NET-007"; }

    std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const override {
        std::vector<Finding> findings;
        if (!catalog.enabled(id())) return findings;
        for (const auto& subnet : inventory.config().subnets) {
            const auto instances = inventory.instancesInSubnet(subnet.id);
            const bool containsSensitive = std::any_of(instances.begin(), instances.end(), [&](const Instance* instance) {
                return configuredSensitive(catalog, *instance);
            });
            const bool containsPublic = std::any_of(instances.begin(), instances.end(), [&](const Instance* instance) {
                const auto enis = inventory.interfacesForAsset(instance->id);
                return !instance->publicIp.empty() || std::any_of(enis.begin(), enis.end(), [](const NetworkInterface* eni) {
                    return !eni->publicIp.empty();
                });
            });
            if (containsSensitive && (containsPublic || inventory.subnetHasInternetRoute(subnet.id))) {
                ReachabilityPath path;
                path.assetId = subnet.id;
                path.assetName = subnet.name;
                path.assetType = "subnet";
                path.provider = subnet.context.provider;
                path.accountId = subnet.context.accountId;
                path.subscriptionId = subnet.context.subscriptionId;
                path.region = subnet.context.region;
                path.subnetId = subnet.id;
                path.routeTableId = subnet.routeTableId;
                path.status = ExposureStatus::AttachedButPrivate;
                path.sensitive = true;
                path.confidence = 0.68;
                path.relatedResources = {subnet.id, subnet.routeTableId};
                findings.push_back(makeNetworkFinding(
                    id(), "Missing segmentation", "subnet", subnet.id, path,
                    "Subnet mixes sensitive workloads with public addressing or public routing."));
            }
        }
        return findings;
    }
};

std::vector<std::unique_ptr<Detector>> defaultDetectors() {
    auto detectors = exposureDetectors();
    detectors.push_back(std::make_unique<InternetFacingSensitiveAssetDetector>());
    detectors.push_back(std::make_unique<RiskyRouteTableDetector>());
    detectors.push_back(std::make_unique<MissingSegmentationDetector>());
    return detectors;
}

} // namespace cloudguard
