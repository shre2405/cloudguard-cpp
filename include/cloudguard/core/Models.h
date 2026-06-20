#pragma once

#include <map>
#include <string>
#include <vector>

namespace cloudguard {

struct PortRange {
    std::string protocol = "tcp";
    int from = -1;
    int to = -1;
};

struct SecurityGroupRule {
    std::string id;
    std::string direction;
    PortRange ports;
    std::vector<std::string> cidrs;
    std::vector<std::string> referencedSecurityGroups;
};

struct CloudContext {
    std::string provider = "unknown";
    std::string accountId;
    std::string subscriptionId;
    std::string region;
    std::string vpcId;
    std::string vnetId;
};

struct SecurityGroup {
    CloudContext context;
    std::string id;
    std::string name;
    std::string nsgId;
    std::vector<SecurityGroupRule> inbound;
    std::vector<SecurityGroupRule> outbound;
    std::map<std::string, std::string> tags;
};

struct Route {
    std::string destinationCidr;
    std::string target;
    std::string internetGatewayId;
    std::string natGatewayId;
};

struct RouteTable {
    CloudContext context;
    std::string id;
    std::string name;
    std::vector<std::string> associatedSubnetIds;
    std::vector<Route> routes;
};

struct Subnet {
    CloudContext context;
    std::string id;
    std::string name;
    std::string cidr;
    std::string routeTableId;
    std::string routeTableAssociation;
    std::string naclId;
    std::string nsgId;
    std::string environment;
    std::map<std::string, std::string> tags;
};

struct NetworkInterface {
    CloudContext context;
    std::string id;
    std::string name;
    std::string assetId;
    std::string subnetId;
    std::vector<std::string> securityGroupIds;
    std::string nsgId;
    std::string publicIp;
    std::string privateIp;
    std::string ipv6Address;
};

struct Instance {
    CloudContext context;
    std::string id;
    std::string name;
    std::vector<std::string> networkInterfaceIds;
    std::string subnetId;
    std::vector<std::string> securityGroupIds;
    std::string publicIp;
    std::string privateIp;
    std::string ipv6Address;
    std::string environment;
    std::string criticality;
    std::string sensitivity;
    std::map<std::string, std::string> tags;
};

struct LoadBalancer {
    CloudContext context;
    std::string id;
    std::string name;
    std::string scheme;
    std::string publicIp;
    std::vector<std::string> subnetIds;
    std::vector<std::string> securityGroupIds;
    int listenerPort = -1;
    std::string targetGroupId;
    std::vector<std::string> targetInstanceIds;
    std::string environment;
    std::string criticality;
    std::string sensitivity;
    std::map<std::string, std::string> tags;
};

struct InvalidResource {
    std::string fileName;
    std::string resourceType;
    std::string resourceId;
    std::string field;
    std::string reason;
    std::string rawResource;
};

enum class ExposureStatus {
    ExposedRuleOnly,
    AttachedButPrivate,
    InternetReachable,
    InternetReachableSensitiveAsset
};

struct ReachabilityPath {
    ExposureStatus status = ExposureStatus::ExposedRuleOnly;
    std::string matchedCidr;
    std::string provider;
    std::string accountId;
    std::string subscriptionId;
    std::string region;
    int cidrPrefixLength = 129;
    std::string assetId;
    std::string assetName;
    std::string assetType;
    std::string eniId;
    std::string subnetId;
    std::string routeTableId;
    std::string internetGatewayId;
    std::string natGatewayId;
    std::string loadBalancerId;
    int lbListenerPort = -1;
    std::string targetGroupId;
    bool hasPublicIp = false;
    bool hasPublicRoute = false;
    bool hasInternetFacingLoadBalancer = false;
    bool hasMatchingPublicRule = false;
    bool sensitive = false;
    std::string environment;
    std::string assetCriticality;
    std::string assetSensitivity;
    double confidence = 0.0;
    std::vector<std::string> relatedResources;
};

struct Finding {
    std::string id;
    std::string ruleId;
    std::string title;
    std::string severity;
    int score = 0;
    std::string resourceType;
    std::string resourceId;
    std::string provider;
    std::string accountId;
    std::string subscriptionId;
    std::string region;
    std::string affectedAssetName;
    std::string affectedAssetId;
    std::string exposureStatus;
    double confidence = 0.0;
    std::string fingerprint;
    std::vector<std::string> relatedResources;
    std::vector<std::string> complianceMapping;
    std::string description;
    std::map<std::string, std::string> evidence;
    std::map<std::string, std::string> structuredEvidence;
    std::vector<std::string> scoreFactors;
    std::vector<std::string> penalties;
    bool suppressionApplied = false;
    std::vector<std::string> remediations;
    std::string remediation;
    std::string firstSeen;
};

struct RejectedConfig {
    std::string fileName;
    std::string reason;
    std::string quarantinePath;
};

struct NormalizedConfig {
    std::vector<SecurityGroup> securityGroups;
    std::vector<RouteTable> routeTables;
    std::vector<Subnet> subnets;
    std::vector<NetworkInterface> networkInterfaces;
    std::vector<Instance> instances;
    std::vector<LoadBalancer> loadBalancers;
    std::vector<RejectedConfig> rejectedConfigs;
    std::vector<InvalidResource> invalidResources;
};

struct RuleDefinition {
    std::string id;
    std::string category;
    std::string title;
    std::string severity;
    int baseScore = 0;
    bool enabled = true;
};

std::string toString(ExposureStatus status);

} // namespace cloudguard
