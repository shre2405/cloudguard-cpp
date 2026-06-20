#pragma once

#include "cloudguard/core/Models.h"
#include "cloudguard/core/RuleCatalog.h"
#include "cloudguard/json/Json.h"

#include <filesystem>

namespace cloudguard {

class JsonReportWriter {
public:
    json::Json buildReport(const NormalizedConfig& config,
                           const RuleCatalog& catalog,
                           const std::vector<Finding>& findings) const;
    void write(const std::filesystem::path& outputPath,
               const NormalizedConfig& config,
               const RuleCatalog& catalog,
               const std::vector<Finding>& findings) const;
};

} // namespace cloudguard
