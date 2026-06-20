#pragma once

#include "cloudguard/core/Models.h"
#include "cloudguard/json/Json.h"

#include <map>
#include <string>

namespace cloudguard {

class Normalizer {
public:
    NormalizedConfig normalize(const std::map<std::string, json::Json>& documents,
                               std::vector<RejectedConfig> rejected) const;

private:
    std::vector<SecurityGroup> normalizeSecurityGroups(const json::Json& document) const;
    std::vector<RouteTable> normalizeRouteTables(const json::Json& document) const;
    std::vector<Subnet> normalizeSubnets(const json::Json& document) const;
    std::vector<Instance> normalizeInstances(const json::Json& document) const;
    std::vector<LoadBalancer> normalizeLoadBalancers(const json::Json& document) const;
};

} // namespace cloudguard
