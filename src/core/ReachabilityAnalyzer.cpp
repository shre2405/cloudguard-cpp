#include "cloudguard/core/ReachabilityAnalyzer.h"

#include <algorithm>

namespace cloudguard {

static std::string firstPublicCidr(const SecurityGroupRule& rule, const RuleCatalog& catalog) {
    for (const auto& cidr : rule.cidrs) {
        if (isBroadPublicCidr(cidr, catalog.riskyCidrMaxPrefixLength())) return cidr;
    }
    for (const auto& cidr : rule.cidrs) {
        if (isPublicCidr(cidr)) return cidr;
    }
    return "";
}

static bool contains(const std::vector<std::string>& values, const std::string& value) {
    return std::find(values.begin(), values.end(), value) != values.end();
}

static bool configuredSensitive(const RuleCatalog& catalog, const Instance& instance) {
    if (instance.sensitivity == "restricted" || instance.sensitivity == "confidential" || instance.sensitivity == "critical") return true;
    if (instance.criticality == "critical") return true;
    for (const auto& tag : instance.tags) {
        if (catalog.isSensitiveTag(tag.first, tag.second)) return true;
    }
    return false;
}

static bool configuredSensitive(const RuleCatalog& catalog, const LoadBalancer& loadBalancer) {
    if (loadBalancer.sensitivity == "restricted" || loadBalancer.sensitivity == "confidential" || loadBalancer.sensitivity == "critical") return true;
    if (loadBalancer.criticality == "critical") return true;
    for (const auto& tag : loadBalancer.tags) {
        if (catalog.isSensitiveTag(tag.first, tag.second)) return true;
    }
    return false;
}

ReachabilityAnalyzer::ReachabilityAnalyzer(const AssetInventory& inventory, const RuleCatalog& catalog)
    : inventory_(inventory), catalog_(catalog) {}

std::vector<ReachabilityPath> ReachabilityAnalyzer::pathsForRule(const SecurityGroup& group,
                                                                 const SecurityGroupRule& rule,
                                                                 int port) const {
    std::vector<ReachabilityPath> paths;
    const auto matchedCidr = firstPublicCidr(rule, catalog_);
    if (matchedCidr.empty() || !exposesPort(rule, port)) return paths;

    for (const auto& instance : inventory_.config().instances) {
        bool attached = contains(instance.securityGroupIds, group.id);
        const NetworkInterface* matchedEni = nullptr;
        for (const auto* eni : inventory_.interfacesForAsset(instance.id)) {
            if (contains(eni->securityGroupIds, group.id)) {
                attached = true;
                matchedEni = eni;
                break;
            }
        }
        if (attached) {
            paths.push_back(pathForInstance(instance, matchedEni, &group, &rule, port, matchedCidr));
        }
    }

    for (const auto& lb : inventory_.config().loadBalancers) {
        if (contains(lb.securityGroupIds, group.id) && (lb.listenerPort == -1 || lb.listenerPort == port)) {
            paths.push_back(pathForLoadBalancer(lb, &group, &rule, port, matchedCidr));
        }
    }

    if (paths.empty()) {
        ReachabilityPath path;
        path.status = ExposureStatus::ExposedRuleOnly;
        path.matchedCidr = matchedCidr;
        path.cidrPrefixLength = cidrPrefixLength(matchedCidr);
        path.hasMatchingPublicRule = true;
        path.confidence = 0.35;
        path.relatedResources = {group.id, rule.id};
        paths.push_back(std::move(path));
    }
    return paths;
}

std::vector<ReachabilityPath> ReachabilityAnalyzer::sensitiveAssetPaths() const {
    std::vector<ReachabilityPath> paths;
    for (const auto& instance : inventory_.config().instances) {
        if (!configuredSensitive(catalog_, instance)) continue;
        const auto enis = inventory_.interfacesForAsset(instance.id);
        if (enis.empty()) {
            paths.push_back(pathForInstance(instance, nullptr, nullptr, nullptr, -1, ""));
        } else {
            for (const auto* eni : enis) paths.push_back(pathForInstance(instance, eni, nullptr, nullptr, -1, ""));
        }
    }
    for (const auto& lb : inventory_.config().loadBalancers) {
        if (configuredSensitive(catalog_, lb)) paths.push_back(pathForLoadBalancer(lb, nullptr, nullptr, lb.listenerPort, ""));
    }
    return paths;
}

ReachabilityPath ReachabilityAnalyzer::pathForInstance(const Instance& instance,
                                                       const NetworkInterface* eni,
                                                       const SecurityGroup* group,
                                                       const SecurityGroupRule* rule,
                                                       int port,
                                                       const std::string& matchedCidr) const {
    ReachabilityPath path;
    path.assetId = instance.id;
    path.assetName = instance.name;
    path.assetType = "instance";
    path.provider = instance.context.provider;
    path.accountId = instance.context.accountId;
    path.subscriptionId = instance.context.subscriptionId;
    path.region = instance.context.region;
    path.eniId = eni ? eni->id : "";
    path.subnetId = eni ? eni->subnetId : instance.subnetId;
    path.hasPublicIp = !(eni ? eni->publicIp : instance.publicIp).empty();
    path.hasPublicRoute = inventory_.subnetHasInternetRoute(path.subnetId);
    path.hasMatchingPublicRule = rule != nullptr;
    path.matchedCidr = matchedCidr;
    path.cidrPrefixLength = matchedCidr.empty() ? 129 : cidrPrefixLength(matchedCidr);
    path.sensitive = configuredSensitive(catalog_, instance);
    path.environment = instance.environment;
    path.assetCriticality = instance.criticality;
    path.assetSensitivity = instance.sensitivity;
    const auto* subnet = inventory_.subnet(path.subnetId);
    if (subnet) path.routeTableId = subnet->routeTableId;
    if (group) path.relatedResources.push_back(group->id);
    if (rule) path.relatedResources.push_back(rule->id);
    if (subnet) path.relatedResources.push_back(subnet->id);
    if (!path.routeTableId.empty()) path.relatedResources.push_back(path.routeTableId);
    if (!path.eniId.empty()) path.relatedResources.push_back(path.eniId);

    const bool lbReachable = !inventory_.loadBalancersForTarget(instance.id).empty();
    for (const auto* lb : inventory_.loadBalancersForTarget(instance.id)) {
        if (lb->scheme == "internet-facing") {
            path.hasInternetFacingLoadBalancer = true;
            path.loadBalancerId = lb->id;
            path.lbListenerPort = lb->listenerPort;
            path.targetGroupId = lb->targetGroupId;
            path.relatedResources.push_back(lb->id);
            break;
        }
    }

    const bool directReachable = path.hasMatchingPublicRule && path.hasPublicIp && path.hasPublicRoute;
    const bool reachableViaLb = lbReachable && path.hasInternetFacingLoadBalancer;
    if (directReachable || reachableViaLb) {
        path.status = path.sensitive ? ExposureStatus::InternetReachableSensitiveAsset : ExposureStatus::InternetReachable;
        path.confidence = directReachable ? 0.95 : 0.82;
    } else {
        path.status = ExposureStatus::AttachedButPrivate;
        path.confidence = 0.65;
    }
    (void)port;
    return path;
}

ReachabilityPath ReachabilityAnalyzer::pathForLoadBalancer(const LoadBalancer& loadBalancer,
                                                           const SecurityGroup* group,
                                                           const SecurityGroupRule* rule,
                                                           int port,
                                                           const std::string& matchedCidr) const {
    ReachabilityPath path;
    path.assetId = loadBalancer.id;
    path.assetName = loadBalancer.name;
    path.assetType = "load_balancer";
    path.provider = loadBalancer.context.provider;
    path.accountId = loadBalancer.context.accountId;
    path.subscriptionId = loadBalancer.context.subscriptionId;
    path.region = loadBalancer.context.region;
    path.loadBalancerId = loadBalancer.id;
    path.lbListenerPort = loadBalancer.listenerPort == -1 ? port : loadBalancer.listenerPort;
    path.targetGroupId = loadBalancer.targetGroupId;
    path.hasPublicIp = !loadBalancer.publicIp.empty() || loadBalancer.scheme == "internet-facing";
    path.hasInternetFacingLoadBalancer = loadBalancer.scheme == "internet-facing";
    path.hasMatchingPublicRule = rule != nullptr;
    path.matchedCidr = matchedCidr;
    path.cidrPrefixLength = matchedCidr.empty() ? 129 : cidrPrefixLength(matchedCidr);
    path.sensitive = configuredSensitive(catalog_, loadBalancer);
    path.environment = loadBalancer.environment;
    path.assetCriticality = loadBalancer.criticality;
    path.assetSensitivity = loadBalancer.sensitivity;
    if (!loadBalancer.subnetIds.empty()) {
        path.subnetId = loadBalancer.subnetIds.front();
        const auto* subnet = inventory_.subnet(path.subnetId);
        if (subnet) path.routeTableId = subnet->routeTableId;
    }
    if (group) path.relatedResources.push_back(group->id);
    if (rule) path.relatedResources.push_back(rule->id);
    path.relatedResources.push_back(loadBalancer.id);
    if (!path.routeTableId.empty()) path.relatedResources.push_back(path.routeTableId);

    if (path.hasInternetFacingLoadBalancer && (path.hasMatchingPublicRule || rule == nullptr)) {
        path.status = path.sensitive ? ExposureStatus::InternetReachableSensitiveAsset : ExposureStatus::InternetReachable;
        path.confidence = path.hasMatchingPublicRule ? 0.9 : 0.75;
    } else {
        path.status = ExposureStatus::AttachedButPrivate;
        path.confidence = 0.6;
    }
    return path;
}

} // namespace cloudguard
