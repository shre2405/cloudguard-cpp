#pragma once

#include "cloudguard/core/Models.h"

#include <filesystem>
#include <map>
#include <set>

namespace cloudguard {

struct Suppression {
    std::string fingerprint;
    std::string expires;
    std::string reason;
};

class RuleCatalog {
public:
    static RuleCatalog defaults();
    static RuleCatalog load(const std::filesystem::path& rulesPath);

    const RuleDefinition* get(const std::string& id) const;
    bool enabled(const std::string& id) const;
    int baseScore(const std::string& id) const;
    std::string severity(const std::string& id) const;
    std::vector<RuleDefinition> rules() const;
    const std::vector<int>& adminPorts() const;
    const std::vector<int>& databasePorts() const;
    const std::vector<int>& sensitivePorts() const;
    int riskyCidrMaxPrefixLength() const;
    const std::vector<std::string>& allowedAdminCidrs() const;
    bool isAllowedAdminCidr(const std::string& cidr) const;
    bool isSensitiveTag(const std::string& key, const std::string& value) const;
    int severityThreshold(const std::string& severity) const;
    const Suppression* suppressionFor(const std::string& fingerprint) const;

private:
    std::map<std::string, RuleDefinition> rules_;
    std::vector<int> adminPorts_;
    std::vector<int> databasePorts_;
    std::vector<int> sensitivePorts_;
    int riskyCidrMaxPrefixLength_ = 8;
    std::vector<std::string> allowedAdminCidrs_;
    std::map<std::string, std::set<std::string>> sensitivityTags_;
    std::map<std::string, int> severityThresholds_;
    std::vector<Suppression> suppressions_;
};

} // namespace cloudguard
