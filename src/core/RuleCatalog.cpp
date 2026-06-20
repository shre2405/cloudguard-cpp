#include "cloudguard/core/RuleCatalog.h"

#include "cloudguard/json/JsonParser.h"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace cloudguard {

static std::vector<int> intArray(const json::Json& value, std::vector<int> fallback) {
    if (!value.isArray()) return fallback;
    std::vector<int> output;
    for (const auto& item : value.asArray()) output.push_back(item.asInt(-1));
    output.erase(std::remove(output.begin(), output.end(), -1), output.end());
    return output.empty() ? fallback : output;
}

static std::vector<std::string> stringArray(const json::Json& value, std::vector<std::string> fallback = {}) {
    if (!value.isArray()) return fallback;
    std::vector<std::string> output;
    for (const auto& item : value.asArray()) {
        const auto text = item.asStringOr("");
        if (!text.empty()) output.push_back(text);
    }
    return output.empty() ? fallback : output;
}

RuleCatalog RuleCatalog::defaults() {
    RuleCatalog catalog;
    const std::vector<RuleDefinition> rules = {
        {"CG-NET-001", "exposure", "Public SSH exposure", "critical", 80, true},
        {"CG-NET-002", "exposure", "Public RDP exposure", "critical", 80, true},
        {"CG-NET-003", "exposure", "Public database exposure", "critical", 84, true},
        {"CG-NET-004", "exposure", "Overly permissive inbound rule", "high", 70, true},
        {"CG-NET-005", "asset", "Internet-facing sensitive asset", "critical", 86, true},
        {"CG-NET-006", "routing", "Risky route table", "high", 68, true},
        {"CG-NET-007", "segmentation", "Missing segmentation", "medium", 60, true},
    };
    for (const auto& rule : rules) catalog.rules_[rule.id] = rule;
    catalog.adminPorts_ = {22, 3389};
    catalog.databasePorts_ = {1433, 1521, 3306, 5432, 6379, 9200, 27017};
    catalog.sensitivePorts_ = {22, 3389, 1433, 1521, 3306, 5432, 6379, 9200, 27017};
    catalog.riskyCidrMaxPrefixLength_ = 8;
    catalog.allowedAdminCidrs_ = {};
    catalog.sensitivityTags_ = {
        {"sensitive", {"true", "yes"}},
        {"data_classification", {"restricted", "confidential"}},
        {"tier", {"database", "db", "management"}},
        {"asset_sensitivity", {"restricted", "confidential", "high", "critical"}}
    };
    catalog.severityThresholds_ = {{"critical", 90}, {"high", 75}, {"medium", 50}, {"low", 0}};
    return catalog;
}

RuleCatalog RuleCatalog::load(const std::filesystem::path& rulesPath) {
    RuleCatalog catalog = defaults();
    if (rulesPath.empty()) return catalog;

    std::ifstream input(rulesPath);
    if (!input) return catalog;
    std::ostringstream buffer;
    buffer << input.rdbuf();
    const auto root = json::parse(buffer.str());
    if (!root.isObject()) return catalog;

    if (root["rules"].isArray()) {
        for (const auto& item : root["rules"].asArray()) {
            const auto id = item["id"].asStringOr("");
            if (id.empty()) continue;
            RuleDefinition rule = catalog.rules_.count(id) ? catalog.rules_[id] : RuleDefinition{};
            rule.id = id;
            rule.category = item["category"].asStringOr(rule.category);
            rule.title = item["title"].asStringOr(rule.title);
            rule.severity = item["severity"].asStringOr(rule.severity.empty() ? "medium" : rule.severity);
            rule.baseScore = item.contains("base_score") ? item["base_score"].asInt(rule.baseScore) : rule.baseScore;
            rule.enabled = item.contains("enabled") ? item["enabled"].asBool(rule.enabled) : rule.enabled;
            catalog.rules_[id] = rule;
        }
    }

    catalog.adminPorts_ = intArray(root["admin_ports"], catalog.adminPorts_);
    catalog.databasePorts_ = intArray(root["database_ports"], catalog.databasePorts_);
    catalog.sensitivePorts_ = intArray(root["sensitive_ports"], catalog.sensitivePorts_);
    catalog.riskyCidrMaxPrefixLength_ = root["risky_cidr_thresholds"]["max_public_prefix_length"].asInt(catalog.riskyCidrMaxPrefixLength_);
    catalog.allowedAdminCidrs_ = stringArray(root["allowed_admin_cidrs"], catalog.allowedAdminCidrs_);

    if (root["sensitivity_tag_keys_values"].isObject()) {
        catalog.sensitivityTags_.clear();
        for (const auto& item : root["sensitivity_tag_keys_values"].asObject()) {
            const auto values = stringArray(item.second, {});
            catalog.sensitivityTags_[item.first] = std::set<std::string>(values.begin(), values.end());
        }
    }

    if (root["severity_thresholds"].isObject()) {
        for (const auto& item : root["severity_thresholds"].asObject()) {
            catalog.severityThresholds_[item.first] = item.second.asInt(catalog.severityThreshold(item.first));
        }
    }

    if (root["suppressions"].isArray()) {
        catalog.suppressions_.clear();
        for (const auto& item : root["suppressions"].asArray()) {
            Suppression suppression;
            suppression.fingerprint = item["fingerprint"].asStringOr("");
            suppression.expires = item["expires"].asStringOr("");
            suppression.reason = item["reason"].asStringOr("");
            if (!suppression.fingerprint.empty()) catalog.suppressions_.push_back(std::move(suppression));
        }
    }

    return catalog;
}

const RuleDefinition* RuleCatalog::get(const std::string& id) const {
    auto it = rules_.find(id);
    return it == rules_.end() ? nullptr : &it->second;
}

bool RuleCatalog::enabled(const std::string& id) const {
    const auto* rule = get(id);
    return rule && rule->enabled;
}

int RuleCatalog::baseScore(const std::string& id) const {
    const auto* rule = get(id);
    return rule ? rule->baseScore : 50;
}

std::string RuleCatalog::severity(const std::string& id) const {
    const auto* rule = get(id);
    return rule ? rule->severity : "medium";
}

std::vector<RuleDefinition> RuleCatalog::rules() const {
    std::vector<RuleDefinition> output;
    for (const auto& pair : rules_) output.push_back(pair.second);
    return output;
}

const std::vector<int>& RuleCatalog::adminPorts() const { return adminPorts_; }
const std::vector<int>& RuleCatalog::databasePorts() const { return databasePorts_; }
const std::vector<int>& RuleCatalog::sensitivePorts() const { return sensitivePorts_; }
int RuleCatalog::riskyCidrMaxPrefixLength() const { return riskyCidrMaxPrefixLength_; }
const std::vector<std::string>& RuleCatalog::allowedAdminCidrs() const { return allowedAdminCidrs_; }

bool RuleCatalog::isAllowedAdminCidr(const std::string& cidr) const {
    return std::find(allowedAdminCidrs_.begin(), allowedAdminCidrs_.end(), cidr) != allowedAdminCidrs_.end();
}

bool RuleCatalog::isSensitiveTag(const std::string& key, const std::string& value) const {
    auto it = sensitivityTags_.find(key);
    return it != sensitivityTags_.end() && it->second.count(value) > 0;
}

int RuleCatalog::severityThreshold(const std::string& severity) const {
    auto it = severityThresholds_.find(severity);
    return it == severityThresholds_.end() ? 0 : it->second;
}

const Suppression* RuleCatalog::suppressionFor(const std::string& fingerprint) const {
    for (const auto& suppression : suppressions_) {
        if (suppression.fingerprint == fingerprint) return &suppression;
    }
    return nullptr;
}

} // namespace cloudguard
