#include "cloudguard/core/AssetInventory.h"
#include "cloudguard/core/JsonReportWriter.h"
#include "cloudguard/core/Normalizer.h"
#include "cloudguard/core/RiskScorer.h"
#include "cloudguard/core/RuleCatalog.h"
#include "cloudguard/detectors/Detector.h"
#include "cloudguard/json/JsonParser.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>

using namespace cloudguard;

namespace {

int failures = 0;

void check(bool condition, const std::string& name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << "\n";
        ++failures;
    }
}

NormalizedConfig normalize(const std::string& securityGroups,
                           const std::string& routeTables,
                           const std::string& subnets,
                           const std::string& instances,
                           const std::string& loadBalancers = "[]") {
    std::map<std::string, json::Json> docs;
    docs["security_groups.json"] = json::parse(securityGroups);
    docs["route_tables.json"] = json::parse(routeTables);
    docs["subnets.json"] = json::parse(subnets);
    docs["instances.json"] = json::parse(instances);
    docs["load_balancers.json"] = json::parse(loadBalancers);
    return Normalizer().normalize(docs, {});
}

std::vector<Finding> run(const NormalizedConfig& config, const RuleCatalog& catalog = RuleCatalog::defaults()) {
    AssetInventory inventory(config);
    RiskScorer scorer(catalog);
    std::vector<Finding> findings;
    for (const auto& detector : defaultDetectors()) {
        auto detected = detector->detect(inventory, catalog);
        for (auto& finding : detected) {
            scorer.score(finding);
            findings.push_back(finding);
        }
    }
    return findings;
}

const Finding* findRule(const std::vector<Finding>& findings, const std::string& ruleId) {
    for (const auto& finding : findings) {
        if (finding.ruleId == ruleId) return &finding;
    }
    return nullptr;
}

void unattachedPublicSgIsNotCritical() {
    auto config = normalize(
        R"([{"id":"sg-open","inbound_rules":[{"id":"ssh","protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]}])",
        R"([])",
        R"([])",
        R"([])");
    auto findings = run(config);
    const auto* ssh = findRule(findings, "CG-NET-001");
    check(ssh != nullptr, "unattached public SG emits lower finding");
    check(ssh && ssh->exposureStatus == "exposed_rule_only", "unattached SG status is exposed_rule_only");
    check(ssh && ssh->severity != "critical", "unattached SG is not critical");
}

void privateSubnetPublicSgIsNotReachable() {
    auto config = normalize(
        R"([{"id":"sg-open","inbound_rules":[{"id":"ssh","protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]}])",
        R"([{"id":"rt-private","routes":[{"destination_cidr":"10.0.0.0/16","target":"local"}]}])",
        R"([{"id":"subnet-private","route_table_id":"rt-private","cidr":"10.0.1.0/24"}])",
        R"([{"id":"i-private","name":"private-admin","subnet_id":"subnet-private","security_group_ids":["sg-open"],"private_ip":"10.0.1.10"}])");
    auto findings = run(config);
    const auto* ssh = findRule(findings, "CG-NET-001");
    check(ssh && ssh->exposureStatus == "attached_but_private", "private subnet public SG status");
    check(ssh && ssh->severity != "critical", "private subnet public SG not critical");
}

void publicSubnetPublicIpPublicSgIsReachable() {
    auto config = normalize(
        R"([{"id":"sg-open","inbound_rules":[{"id":"ssh","protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]}])",
        R"([{"id":"rt-public","routes":[{"destination_cidr":"0.0.0.0/0","target":"igw-1","internet_gateway_id":"igw-1"}]}])",
        R"([{"id":"subnet-public","route_table_id":"rt-public","cidr":"10.0.2.0/24"}])",
        R"([{"id":"i-public","name":"public-admin","subnet_id":"subnet-public","security_group_ids":["sg-open"],"public_ip":"203.0.113.10","environment":"prod"}])");
    auto findings = run(config);
    const auto* ssh = findRule(findings, "CG-NET-001");
    check(ssh && ssh->exposureStatus == "internet_reachable", "public path is internet_reachable");
    check(ssh && ssh->severity == "critical", "public admin path is critical");
}

void sensitiveDatabasePublicPathIsCritical() {
    auto config = normalize(
        R"([{"id":"sg-db","inbound_rules":[{"id":"pg","protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["0.0.0.0/0"]}]}])",
        R"([{"id":"rt-public","routes":[{"destination_cidr":"0.0.0.0/0","target":"igw-1"}]}])",
        R"([{"id":"subnet-public","route_table_id":"rt-public","cidr":"10.0.3.0/24"}])",
        R"([{"id":"i-db","name":"payments-db","subnet_id":"subnet-public","security_group_ids":["sg-db"],"public_ip":"203.0.113.20","environment":"prod","asset_criticality":"critical","asset_sensitivity":"restricted","tags":{"tier":"database"}}])");
    auto findings = run(config);
    const auto* db = findRule(findings, "CG-NET-003");
    check(db && db->exposureStatus == "internet_reachable_sensitive_asset", "sensitive DB status");
    check(db && db->severity == "critical", "sensitive DB public path critical");
}

void publicWebLoadBalancerDoesNotTriggerAdminOrDb() {
    auto config = normalize(
        R"([{"id":"sg-web","inbound_rules":[{"id":"https","protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]}])",
        R"([{"id":"rt-public","routes":[{"destination_cidr":"0.0.0.0/0","target":"igw-1"}]}])",
        R"([{"id":"subnet-public","route_table_id":"rt-public","cidr":"10.0.4.0/24"}])",
        R"([])",
        R"([{"id":"lb-web","name":"web","scheme":"internet-facing","subnet_ids":["subnet-public"],"security_group_ids":["sg-web"],"lb_listener_port":443,"target_group_id":"tg-web","environment":"prod"}])");
    auto findings = run(config);
    check(findRule(findings, "CG-NET-001") == nullptr, "web LB no SSH finding");
    check(findRule(findings, "CG-NET-002") == nullptr, "web LB no RDP finding");
    check(findRule(findings, "CG-NET-003") == nullptr, "web LB no DB finding");
}

void broadCidrDetection() {
    check(isBroadPublicCidr("0.0.0.0/1", 8), "0.0.0.0/1 broad");
    check(isBroadPublicCidr("128.0.0.0/1", 8), "128.0.0.0/1 broad");
    check(!isPrivateCidr("8.8.8.0/24"), "public range not private");
    check(isPrivateCidr("10.0.0.0/8"), "RFC1918 private");
}

void malformedResourceSchemaRejected() {
    auto config = normalize(
        R"([])",
        R"([{"id":"rt-private","routes":[]}])",
        R"([{"id":"subnet-bad","cidr":"10.0.5.0/24"}])",
        R"([{"id":"i-bad","security_group_ids":[]}])");
    check(config.subnets.empty(), "invalid subnet dropped");
    check(config.instances.empty(), "invalid instance dropped");
    check(config.invalidResources.size() >= 2, "invalid resources reported");
}

void ruleOverrideBehavior() {
    const auto rulesPath = std::filesystem::temp_directory_path() / "cloudguard-rules-test.json";
    std::ofstream rules(rulesPath);
    rules << R"({"rules":[{"id":"CG-NET-001","enabled":false}],"database_ports":[15432],"severity_thresholds":{"critical":95,"high":75,"medium":50,"low":0}})";
    rules.close();
    auto catalog = RuleCatalog::load(rulesPath);
    auto config = normalize(
        R"([{"id":"sg-open","inbound_rules":[{"id":"ssh","protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]},{"id":"db","protocol":"tcp","from_port":15432,"to_port":15432,"cidrs":["0.0.0.0/0"]}]}])",
        R"([{"id":"rt-public","routes":[{"destination_cidr":"0.0.0.0/0","target":"igw-1"}]}])",
        R"([{"id":"subnet-public","route_table_id":"rt-public","cidr":"10.0.6.0/24"}])",
        R"([{"id":"i-db","subnet_id":"subnet-public","security_group_ids":["sg-open"],"public_ip":"203.0.113.30"}])");
    auto findings = run(config, catalog);
    check(findRule(findings, "CG-NET-001") == nullptr, "disabled SSH rule suppressed");
    check(findRule(findings, "CG-NET-003") != nullptr, "database port override works");
}

void reportSchemaSnapshot() {
    auto config = normalize(
        R"([{"id":"sg-open","inbound_rules":[{"id":"ssh","protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]}])",
        R"([])",
        R"([])",
        R"([])");
    auto catalog = RuleCatalog::defaults();
    auto findings = run(config, catalog);
    JsonReportWriter writer;
    const auto report = writer.buildReport(config, catalog, findings);
    check(report["schema_version"].asStringOr("") == "2.0", "report schema version");
    check(report["summary"]["dropped_resource_count"].isNumber(), "report dropped resource count");
    check(report["findings"].isArray(), "report findings array");
    check(!report["findings"].asArray().empty() && report["findings"].asArray().front()["structured_evidence"].isObject(),
          "report structured evidence");
    check(!report["findings"].asArray().empty() && report["findings"].asArray().front()["score_factors"].isArray(),
          "report score factors");
    check(!report["findings"].asArray().empty() && report["findings"].asArray().front()["penalties"].isArray(),
          "report penalties");
    check(!report["findings"].asArray().empty() && report["findings"].asArray().front()["suppression_applied"].isBool(),
          "report suppression flag");
}

} // namespace

int main() {
    unattachedPublicSgIsNotCritical();
    privateSubnetPublicSgIsNotReachable();
    publicSubnetPublicIpPublicSgIsReachable();
    sensitiveDatabasePublicPathIsCritical();
    publicWebLoadBalancerDoesNotTriggerAdminOrDb();
    broadCidrDetection();
    malformedResourceSchemaRejected();
    ruleOverrideBehavior();
    reportSchemaSnapshot();

    if (failures != 0) {
        std::cerr << failures << " CloudGuard-Cpp v2 test(s) failed\n";
        return 1;
    }
    std::cout << "CloudGuard-Cpp v2 tests passed\n";
    return 0;
}
