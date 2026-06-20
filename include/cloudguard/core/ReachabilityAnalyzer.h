#pragma once

#include "cloudguard/core/AssetInventory.h"
#include "cloudguard/core/RuleCatalog.h"

namespace cloudguard {

class ReachabilityAnalyzer {
public:
    ReachabilityAnalyzer(const AssetInventory& inventory, const RuleCatalog& catalog);

    std::vector<ReachabilityPath> pathsForRule(const SecurityGroup& group,
                                               const SecurityGroupRule& rule,
                                               int port) const;
    std::vector<ReachabilityPath> sensitiveAssetPaths() const;

private:
    ReachabilityPath pathForInstance(const Instance& instance,
                                     const NetworkInterface* eni,
                                     const SecurityGroup* group,
                                     const SecurityGroupRule* rule,
                                     int port,
                                     const std::string& matchedCidr) const;
    ReachabilityPath pathForLoadBalancer(const LoadBalancer& loadBalancer,
                                         const SecurityGroup* group,
                                         const SecurityGroupRule* rule,
                                         int port,
                                         const std::string& matchedCidr) const;

    const AssetInventory& inventory_;
    const RuleCatalog& catalog_;
};

} // namespace cloudguard
