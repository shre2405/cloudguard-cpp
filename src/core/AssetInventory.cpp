#include "cloudguard/core/AssetInventory.h"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace cloudguard {

AssetInventory::AssetInventory(NormalizedConfig config) : config_(std::move(config)) {
    for (const auto& sg : config_.securityGroups) securityGroups_[sg.id] = &sg;
    for (const auto& rt : config_.routeTables) routeTables_[rt.id] = &rt;
    for (const auto& subnetItem : config_.subnets) subnets_[subnetItem.id] = &subnetItem;
    for (const auto& eni : config_.networkInterfaces) networkInterfaces_[eni.id] = &eni;
    for (const auto& instanceItem : config_.instances) instances_[instanceItem.id] = &instanceItem;
}

const NormalizedConfig& AssetInventory::config() const { return config_; }

const SecurityGroup* AssetInventory::securityGroup(const std::string& id) const {
    auto it = securityGroups_.find(id);
    return it == securityGroups_.end() ? nullptr : it->second;
}

const RouteTable* AssetInventory::routeTable(const std::string& id) const {
    auto it = routeTables_.find(id);
    return it == routeTables_.end() ? nullptr : it->second;
}

const Subnet* AssetInventory::subnet(const std::string& id) const {
    auto it = subnets_.find(id);
    return it == subnets_.end() ? nullptr : it->second;
}

const NetworkInterface* AssetInventory::networkInterface(const std::string& id) const {
    auto it = networkInterfaces_.find(id);
    return it == networkInterfaces_.end() ? nullptr : it->second;
}

const Instance* AssetInventory::instance(const std::string& id) const {
    auto it = instances_.find(id);
    return it == instances_.end() ? nullptr : it->second;
}

bool AssetInventory::subnetHasInternetRoute(const std::string& subnetId) const {
    const auto* subnetItem = subnet(subnetId);
    if (!subnetItem) return false;
    const auto* table = routeTable(subnetItem->routeTableId);
    if (!table) {
        for (const auto& candidate : config_.routeTables) {
            if (std::find(candidate.associatedSubnetIds.begin(), candidate.associatedSubnetIds.end(), subnetId) != candidate.associatedSubnetIds.end()) {
                table = &candidate;
                break;
            }
        }
    }
    if (!table) return false;
    return std::any_of(table->routes.begin(), table->routes.end(), [](const Route& route) {
        return isPublicCidr(route.destinationCidr) && isInternetGatewayTarget(route.target + route.internetGatewayId);
    });
}

static std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

static bool sensitivityValue(const std::string& value) {
    const auto v = lower(value);
    return v == "true" || v == "yes" || v == "restricted" || v == "confidential" ||
           v == "sensitive" || v == "high" || v == "critical" || v == "database" ||
           v == "db" || v == "management";
}

static bool sensitiveTags(const std::map<std::string, std::string>& tags) {
    for (const auto& tag : tags) {
        const auto key = lower(tag.first);
        if ((key == "sensitive" || key == "data_classification" || key == "tier" || key == "asset_sensitivity") &&
            sensitivityValue(tag.second)) {
            return true;
        }
    }
    return false;
}

bool AssetInventory::isSensitive(const Instance& instance) const {
    return sensitivityValue(instance.sensitivity) || sensitivityValue(instance.criticality) || sensitiveTags(instance.tags);
}

bool AssetInventory::isSensitive(const LoadBalancer& loadBalancer) const {
    return sensitivityValue(loadBalancer.sensitivity) || sensitivityValue(loadBalancer.criticality) || sensitiveTags(loadBalancer.tags);
}

std::vector<const Instance*> AssetInventory::instancesInSubnet(const std::string& subnetId) const {
    std::vector<const Instance*> output;
    for (const auto& instanceItem : config_.instances) {
        if (instanceItem.subnetId == subnetId) output.push_back(&instanceItem);
        for (const auto& eniId : instanceItem.networkInterfaceIds) {
            const auto* eni = networkInterface(eniId);
            if (eni && eni->subnetId == subnetId) output.push_back(&instanceItem);
        }
    }
    return output;
}

std::vector<const NetworkInterface*> AssetInventory::interfacesForAsset(const std::string& assetId) const {
    std::vector<const NetworkInterface*> output;
    for (const auto& eni : config_.networkInterfaces) {
        if (eni.assetId == assetId) output.push_back(&eni);
    }
    return output;
}

std::vector<const LoadBalancer*> AssetInventory::loadBalancersForTarget(const std::string& assetId) const {
    std::vector<const LoadBalancer*> output;
    for (const auto& lb : config_.loadBalancers) {
        if (std::find(lb.targetInstanceIds.begin(), lb.targetInstanceIds.end(), assetId) != lb.targetInstanceIds.end()) {
            output.push_back(&lb);
        }
    }
    return output;
}

static bool parseIpv4(const std::string& ip, unsigned long& value) {
    std::istringstream input(ip);
    std::string token;
    unsigned long result = 0;
    int count = 0;
    while (std::getline(input, token, '.')) {
        if (token.empty()) return false;
        const auto part = std::stoul(token);
        if (part > 255) return false;
        result = (result << 8U) | part;
        ++count;
    }
    if (count != 4) return false;
    value = result;
    return true;
}

int cidrPrefixLength(const std::string& cidr) {
    const auto slash = cidr.find('/');
    if (slash == std::string::npos) return cidr.find(':') == std::string::npos ? 32 : 128;
    try {
        return std::stoi(cidr.substr(slash + 1));
    } catch (...) {
        return cidr.find(':') == std::string::npos ? 32 : 128;
    }
}

bool isPrivateCidr(const std::string& cidr) {
    const auto slash = cidr.find('/');
    const auto ip = slash == std::string::npos ? cidr : cidr.substr(0, slash);
    unsigned long value = 0;
    if (!parseIpv4(ip, value)) {
        return cidr.rfind("fc", 0) == 0 || cidr.rfind("fd", 0) == 0 || cidr.rfind("fe80", 0) == 0;
    }
    const unsigned long first = (value >> 24U) & 0xffU;
    const unsigned long second = (value >> 16U) & 0xffU;
    return first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168);
}

bool isPublicCidr(const std::string& cidr) {
    if (cidr == "::/0" || cidr == "0/0") return true;
    if (isPrivateCidr(cidr)) return false;
    const auto prefix = cidrPrefixLength(cidr);
    return prefix == 0 || prefix <= 1 || cidr == "0.0.0.0/0";
}

bool isBroadPublicCidr(const std::string& cidr, int maxPrefixLength) {
    return !isPrivateCidr(cidr) && cidrPrefixLength(cidr) <= maxPrefixLength;
}

bool exposesPort(const SecurityGroupRule& rule, int port) {
    if (rule.ports.protocol != "tcp" && rule.ports.protocol != "-1" && rule.ports.protocol != "all") return false;
    return rule.ports.from <= port && port <= rule.ports.to;
}

bool isAllPorts(const SecurityGroupRule& rule) {
    return rule.ports.from <= 0 && rule.ports.to >= 65535;
}

bool isInternetGatewayTarget(const std::string& target) {
    return target.rfind("igw-", 0) == 0 || target.find("igw-") != std::string::npos ||
           target == "internet_gateway" || target == "internet-gateway";
}

} // namespace cloudguard
