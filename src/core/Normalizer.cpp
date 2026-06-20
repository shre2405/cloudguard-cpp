#include "cloudguard/core/Normalizer.h"

#include "cloudguard/core/ConfigValidator.h"

#include <algorithm>

namespace cloudguard {

static const json::Json::Array& collection(const json::Json& document, const std::string& key) {
    if (document.isArray()) return document.asArray();
    if (document.isObject() && document.contains(key) && document[key].isArray()) return document[key].asArray();
    static const json::Json::Array empty;
    return empty;
}

static CloudContext contextFrom(const json::Json& item) {
    CloudContext context;
    context.provider = item["provider"].asStringOr("aws");
    context.accountId = item["account_id"].asStringOr("");
    context.subscriptionId = item["subscription_id"].asStringOr("");
    context.region = item["region"].asStringOr("");
    context.vpcId = item["vpc_id"].asStringOr("");
    context.vnetId = item["vnet_id"].asStringOr("");
    return context;
}

static std::map<std::string, std::string> tagsFrom(const json::Json& value) {
    std::map<std::string, std::string> tags;
    if (!value.isObject()) return tags;
    for (const auto& item : value.asObject()) tags[item.first] = item.second.asStringOr("");
    return tags;
}

static std::vector<std::string> stringArray(const json::Json& value) {
    std::vector<std::string> output;
    if (!value.isArray()) return output;
    for (const auto& item : value.asArray()) output.push_back(item.asStringOr(""));
    output.erase(std::remove(output.begin(), output.end(), ""), output.end());
    return output;
}

static PortRange portsFrom(const json::Json& rule) {
    PortRange ports;
    ports.protocol = rule["protocol"].asStringOr("tcp");
    ports.from = rule.contains("from_port") ? rule["from_port"].asInt(-1) : rule["port"].asInt(-1);
    ports.to = rule.contains("to_port") ? rule["to_port"].asInt(ports.from) : rule["port"].asInt(ports.from);
    if (ports.protocol == "-1" || ports.protocol == "all") {
        ports.from = 0;
        ports.to = 65535;
    }
    return ports;
}

static SecurityGroupRule ruleFrom(const json::Json& item, const std::string& direction, size_t index) {
    SecurityGroupRule rule;
    rule.id = item["id"].asStringOr(direction + "-" + std::to_string(index));
    rule.direction = item["direction"].asStringOr(direction);
    rule.ports = portsFrom(item);
    rule.cidrs = stringArray(item["cidrs"]);
    if (rule.cidrs.empty()) rule.cidrs = stringArray(item["cidr_blocks"]);
    if (rule.cidrs.empty()) rule.cidrs = stringArray(item["source_cidrs"]);
    if (item.contains("cidr")) rule.cidrs.push_back(item["cidr"].asStringOr(""));
    rule.referencedSecurityGroups = stringArray(item["security_groups"]);
    return rule;
}

static void validateResources(const json::Json& document,
                              const std::string& fileName,
                              const std::string& resourceType,
                              const std::vector<std::string>& requiredAnyIdFields,
                              const std::vector<std::string>& requiredFields,
                              std::vector<InvalidResource>& invalidResources) {
    for (const auto& item : collection(document, resourceType + "s")) {
        bool hasId = false;
        for (const auto& field : requiredAnyIdFields) {
            hasId = hasId || (item.contains(field) && item[field].isString() && !item[field].asString().empty());
        }
        const auto resourceId = item["id"].asStringOr(item["instance_id"].asStringOr(item["arn"].asStringOr("")));
        if (!hasId) {
            invalidResources.push_back({fileName, resourceType, resourceId, requiredAnyIdFields.empty() ? "id" : requiredAnyIdFields.front(),
                                        "required identifier field is missing or empty", item.dump(0)});
            continue;
        }
        for (const auto& field : requiredFields) {
            if (!item.contains(field) || !item[field].isString() || item[field].asString().empty()) {
                invalidResources.push_back({fileName, resourceType, resourceId, field,
                                            "required string field is missing or empty", item.dump(0)});
            }
        }
    }
}

NormalizedConfig Normalizer::normalize(const std::map<std::string, json::Json>& documents,
                                       std::vector<RejectedConfig> rejected) const {
    NormalizedConfig config;
    auto get = [&](const std::string& key) -> const json::Json& {
        auto it = documents.find(key);
        return it == documents.end() ? json::nullJson() : it->second;
    };
    config.securityGroups = normalizeSecurityGroups(get("security_groups.json"));
    config.routeTables = normalizeRouteTables(get("route_tables.json"));
    config.subnets = normalizeSubnets(get("subnets.json"));
    config.instances = normalizeInstances(get("instances.json"));
    config.loadBalancers = normalizeLoadBalancers(get("load_balancers.json"));
    config.rejectedConfigs = std::move(rejected);
    validateResources(get("security_groups.json"), "security_groups.json", "security_group", {"id", "group_id"}, {}, config.invalidResources);
    validateResources(get("route_tables.json"), "route_tables.json", "route_table", {"id"}, {}, config.invalidResources);
    validateResources(get("subnets.json"), "subnets.json", "subnet", {"id"}, {"route_table_id"}, config.invalidResources);
    validateResources(get("instances.json"), "instances.json", "instance", {"id", "instance_id"}, {"subnet_id"}, config.invalidResources);
    validateResources(get("load_balancers.json"), "load_balancers.json", "load_balancer", {"id", "arn"}, {}, config.invalidResources);

    for (const auto& instance : config.instances) {
        if (instance.networkInterfaceIds.empty()) {
            NetworkInterface eni;
            eni.context = instance.context;
            eni.id = instance.id + "-primary-nic";
            eni.name = instance.name + "-primary";
            eni.assetId = instance.id;
            eni.subnetId = instance.subnetId;
            eni.securityGroupIds = instance.securityGroupIds;
            eni.publicIp = instance.publicIp;
            eni.privateIp = instance.privateIp;
            eni.ipv6Address = instance.ipv6Address;
            config.networkInterfaces.push_back(std::move(eni));
        }
    }

    return config;
}

std::vector<SecurityGroup> Normalizer::normalizeSecurityGroups(const json::Json& document) const {
    std::vector<SecurityGroup> output;
    std::vector<InvalidResource> unused;
    for (const auto& item : collection(document, "security_groups")) {
        if (!requireStringField(item, "security_groups.json", "security_group", "id", unused) &&
            !item["group_id"].isString()) continue;
        SecurityGroup group;
        group.context = contextFrom(item);
        group.id = item["id"].asStringOr(item["group_id"].asStringOr(""));
        group.name = item["name"].asStringOr(item["group_name"].asStringOr(group.id));
        group.nsgId = item["nsg_id"].asStringOr("");
        group.tags = tagsFrom(item["tags"]);
        size_t index = 0;
        for (const auto& rule : collection(item["inbound_rules"], "rules")) group.inbound.push_back(ruleFrom(rule, "inbound", index++));
        index = 0;
        for (const auto& rule : collection(item["outbound_rules"], "rules")) group.outbound.push_back(ruleFrom(rule, "outbound", index++));
        output.push_back(std::move(group));
    }
    return output;
}

std::vector<RouteTable> Normalizer::normalizeRouteTables(const json::Json& document) const {
    std::vector<RouteTable> output;
    for (const auto& item : collection(document, "route_tables")) {
        if (!item["id"].isString()) continue;
        RouteTable table;
        table.context = contextFrom(item);
        table.id = item["id"].asStringOr("");
        table.name = item["name"].asStringOr(table.id);
        table.associatedSubnetIds = stringArray(item["associated_subnet_ids"]);
        if (table.associatedSubnetIds.empty()) table.associatedSubnetIds = stringArray(item["route_table_association"]);
        for (const auto& routeItem : collection(item["routes"], "routes")) {
            table.routes.push_back({
                routeItem["destination_cidr"].asStringOr(routeItem["destination"].asStringOr("")),
                routeItem["target"].asStringOr(routeItem["gateway_id"].asStringOr("")),
                routeItem["internet_gateway_id"].asStringOr(""),
                routeItem["nat_gateway_id"].asStringOr("")
            });
        }
        output.push_back(std::move(table));
    }
    return output;
}

std::vector<Subnet> Normalizer::normalizeSubnets(const json::Json& document) const {
    std::vector<Subnet> output;
    for (const auto& item : collection(document, "subnets")) {
        if (!item["id"].isString() || !item["route_table_id"].isString()) continue;
        Subnet subnet;
        subnet.context = contextFrom(item);
        subnet.id = item["id"].asStringOr("");
        subnet.name = item["name"].asStringOr(subnet.id);
        subnet.cidr = item["cidr"].asStringOr(item["cidr_block"].asStringOr(""));
        subnet.routeTableId = item["route_table_id"].asStringOr("");
        subnet.routeTableAssociation = item["route_table_association"].asStringOr(subnet.routeTableId);
        subnet.naclId = item["nacl_id"].asStringOr("");
        subnet.nsgId = item["nsg_id"].asStringOr("");
        subnet.environment = item["environment"].asStringOr("");
        subnet.tags = tagsFrom(item["tags"]);
        output.push_back(std::move(subnet));
    }
    return output;
}

std::vector<Instance> Normalizer::normalizeInstances(const json::Json& document) const {
    std::vector<Instance> output;
    for (const auto& item : collection(document, "instances")) {
        if ((!item["id"].isString() && !item["instance_id"].isString()) || !item["subnet_id"].isString()) continue;
        Instance instance;
        instance.context = contextFrom(item);
        instance.id = item["id"].asStringOr(item["instance_id"].asStringOr(""));
        instance.name = item["name"].asStringOr(instance.id);
        instance.networkInterfaceIds = stringArray(item["network_interface_ids"]);
        if (instance.networkInterfaceIds.empty()) instance.networkInterfaceIds = stringArray(item["eni_ids"]);
        instance.subnetId = item["subnet_id"].asStringOr("");
        instance.securityGroupIds = stringArray(item["security_group_ids"]);
        instance.publicIp = item["public_ip"].asStringOr(item["has_public_ip"].asBool(false) ? "unknown-public-ip" : "");
        instance.privateIp = item["private_ip"].asStringOr("");
        instance.ipv6Address = item["ipv6_address"].asStringOr("");
        instance.environment = item["environment"].asStringOr(item["tags"]["environment"].asStringOr(""));
        instance.criticality = item["asset_criticality"].asStringOr(item["criticality"].asStringOr(""));
        instance.sensitivity = item["asset_sensitivity"].asStringOr(item["sensitivity"].asStringOr(""));
        instance.tags = tagsFrom(item["tags"]);
        output.push_back(std::move(instance));
    }
    return output;
}

std::vector<LoadBalancer> Normalizer::normalizeLoadBalancers(const json::Json& document) const {
    std::vector<LoadBalancer> output;
    for (const auto& item : collection(document, "load_balancers")) {
        if (!item["id"].isString() && !item["arn"].isString()) continue;
        LoadBalancer lb;
        lb.context = contextFrom(item);
        lb.id = item["id"].asStringOr(item["arn"].asStringOr(""));
        lb.name = item["name"].asStringOr(lb.id);
        lb.scheme = item["scheme"].asStringOr("internal");
        lb.publicIp = item["public_ip"].asStringOr("");
        lb.subnetIds = stringArray(item["subnet_ids"]);
        lb.securityGroupIds = stringArray(item["security_group_ids"]);
        lb.listenerPort = item["lb_listener_port"].asInt(item["listener_port"].asInt(-1));
        lb.targetGroupId = item["target_group_id"].asStringOr("");
        lb.targetInstanceIds = stringArray(item["target_instance_ids"]);
        lb.environment = item["environment"].asStringOr(item["tags"]["environment"].asStringOr(""));
        lb.criticality = item["asset_criticality"].asStringOr(item["criticality"].asStringOr(""));
        lb.sensitivity = item["asset_sensitivity"].asStringOr(item["sensitivity"].asStringOr(""));
        lb.tags = tagsFrom(item["tags"]);
        output.push_back(std::move(lb));
    }
    return output;
}

std::string toString(ExposureStatus status) {
    switch (status) {
    case ExposureStatus::ExposedRuleOnly: return "exposed_rule_only";
    case ExposureStatus::AttachedButPrivate: return "attached_but_private";
    case ExposureStatus::InternetReachable: return "internet_reachable";
    case ExposureStatus::InternetReachableSensitiveAsset: return "internet_reachable_sensitive_asset";
    }
    return "exposed_rule_only";
}

} // namespace cloudguard
