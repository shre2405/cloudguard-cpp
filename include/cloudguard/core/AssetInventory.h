#pragma once

#include "cloudguard/core/Models.h"

#include <map>
#include <string>
#include <vector>

namespace cloudguard {

class AssetInventory {
public:
    explicit AssetInventory(NormalizedConfig config);

    const NormalizedConfig& config() const;
    const SecurityGroup* securityGroup(const std::string& id) const;
    const RouteTable* routeTable(const std::string& id) const;
    const Subnet* subnet(const std::string& id) const;
    const NetworkInterface* networkInterface(const std::string& id) const;
    const Instance* instance(const std::string& id) const;
    bool subnetHasInternetRoute(const std::string& subnetId) const;
    bool isSensitive(const Instance& instance) const;
    bool isSensitive(const LoadBalancer& loadBalancer) const;
    std::vector<const Instance*> instancesInSubnet(const std::string& subnetId) const;
    std::vector<const NetworkInterface*> interfacesForAsset(const std::string& assetId) const;
    std::vector<const LoadBalancer*> loadBalancersForTarget(const std::string& assetId) const;

private:
    NormalizedConfig config_;
    std::map<std::string, const SecurityGroup*> securityGroups_;
    std::map<std::string, const RouteTable*> routeTables_;
    std::map<std::string, const Subnet*> subnets_;
    std::map<std::string, const NetworkInterface*> networkInterfaces_;
    std::map<std::string, const Instance*> instances_;
};

bool isPublicCidr(const std::string& cidr);
bool isPrivateCidr(const std::string& cidr);
bool isBroadPublicCidr(const std::string& cidr, int maxPrefixLength);
int cidrPrefixLength(const std::string& cidr);
bool exposesPort(const SecurityGroupRule& rule, int port);
bool isAllPorts(const SecurityGroupRule& rule);
bool isInternetGatewayTarget(const std::string& target);

} // namespace cloudguard
