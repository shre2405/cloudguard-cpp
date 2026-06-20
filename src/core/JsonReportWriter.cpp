#include "cloudguard/core/JsonReportWriter.h"

#include <algorithm>
#include <fstream>

namespace cloudguard {

static json::Json::Object stringMap(const std::map<std::string, std::string>& input) {
    json::Json::Object object;
    for (const auto& item : input) object[item.first] = item.second;
    return object;
}

static json::Json::Array stringArray(const std::vector<std::string>& input) {
    json::Json::Array array;
    for (const auto& item : input) array.emplace_back(item);
    return array;
}

json::Json JsonReportWriter::buildReport(const NormalizedConfig& config,
                                         const RuleCatalog& catalog,
                                         const std::vector<Finding>& findings) const {
    json::Json::Array findingArray;
    int maxScore = 0;
    int critical = 0;
    int high = 0;
    int medium = 0;
    int low = 0;

    for (const auto& finding : findings) {
        maxScore = std::max(maxScore, finding.score);
        if (finding.severity == "critical") ++critical;
        else if (finding.severity == "high") ++high;
        else if (finding.severity == "medium") ++medium;
        else ++low;

        findingArray.emplace_back(json::Json::Object{
            {"id", finding.id},
            {"rule_id", finding.ruleId},
            {"title", finding.title},
            {"severity", finding.severity},
            {"score", finding.score},
            {"provider", finding.provider},
            {"account_id", finding.accountId},
            {"subscription_id", finding.subscriptionId},
            {"region", finding.region},
            {"resource_type", finding.resourceType},
            {"resource_id", finding.resourceId},
            {"affected_asset_name", finding.affectedAssetName},
            {"affected_asset_id", finding.affectedAssetId},
            {"related_resources", stringArray(finding.relatedResources)},
            {"exposure_status", finding.exposureStatus},
            {"confidence", finding.confidence},
            {"fingerprint", finding.fingerprint},
            {"compliance_mapping", stringArray(finding.complianceMapping)},
            {"first_seen", finding.firstSeen},
            {"description", finding.description},
            {"evidence", stringMap(finding.evidence)},
            {"structured_evidence", stringMap(finding.structuredEvidence)},
            {"score_factors", stringArray(finding.scoreFactors)},
            {"penalties", stringArray(finding.penalties)},
            {"suppression_applied", finding.suppressionApplied},
            {"remediation", finding.remediation},
            {"remediations", stringArray(finding.remediations)}
        });
    }

    json::Json::Array rejectedArray;
    for (const auto& rejected : config.rejectedConfigs) {
        rejectedArray.emplace_back(json::Json::Object{
            {"file", rejected.fileName},
            {"reason", rejected.reason},
            {"quarantine_path", rejected.quarantinePath}
        });
    }

    json::Json::Array invalidArray;
    for (const auto& invalid : config.invalidResources) {
        invalidArray.emplace_back(json::Json::Object{
            {"file", invalid.fileName},
            {"resource_type", invalid.resourceType},
            {"resource_id", invalid.resourceId},
            {"field", invalid.field},
            {"reason", invalid.reason},
            {"raw_resource", invalid.rawResource}
        });
    }

    json::Json::Array ruleArray;
    for (const auto& rule : catalog.rules()) {
        ruleArray.emplace_back(json::Json::Object{
            {"id", rule.id},
            {"category", rule.category},
            {"title", rule.title},
            {"enabled", rule.enabled},
            {"base_score", rule.baseScore},
            {"severity", rule.severity}
        });
    }

    return json::Json::Object{
        {"tool", "CloudGuard-Cpp"},
        {"schema_version", "2.0"},
        {"summary", json::Json::Object{
            {"finding_count", static_cast<int>(findings.size())},
            {"critical", critical},
            {"high", high},
            {"medium", medium},
            {"low", low},
            {"max_score", maxScore},
            {"rejected_config_count", static_cast<int>(config.rejectedConfigs.size())},
            {"dropped_resource_count", static_cast<int>(config.invalidResources.size())}
        }},
        {"inventory", json::Json::Object{
            {"security_groups", static_cast<int>(config.securityGroups.size())},
            {"route_tables", static_cast<int>(config.routeTables.size())},
            {"subnets", static_cast<int>(config.subnets.size())},
            {"network_interfaces", static_cast<int>(config.networkInterfaces.size())},
            {"instances", static_cast<int>(config.instances.size())},
            {"load_balancers", static_cast<int>(config.loadBalancers.size())}
        }},
        {"rules", ruleArray},
        {"findings", findingArray},
        {"rejected_configs", rejectedArray},
        {"invalid_resources", invalidArray}
    };
}

void JsonReportWriter::write(const std::filesystem::path& outputPath,
                             const NormalizedConfig& config,
                             const RuleCatalog& catalog,
                             const std::vector<Finding>& findings) const {
    if (outputPath.has_parent_path()) std::filesystem::create_directories(outputPath.parent_path());
    std::ofstream output(outputPath);
    output << buildReport(config, catalog, findings).dump(2) << "\n";
}

} // namespace cloudguard
