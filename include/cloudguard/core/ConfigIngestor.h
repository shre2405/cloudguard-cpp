#pragma once

#include "cloudguard/core/Models.h"
#include "cloudguard/json/Json.h"

#include <filesystem>
#include <map>

namespace cloudguard {

class ConfigIngestor {
public:
    explicit ConfigIngestor(std::filesystem::path quarantineDirectory);

    std::map<std::string, json::Json> ingestDirectory(const std::filesystem::path& inputDirectory,
                                                      std::vector<RejectedConfig>& rejected) const;

private:
    json::Json ingestFile(const std::filesystem::path& filePath, std::vector<RejectedConfig>& rejected) const;
    void quarantine(const std::filesystem::path& filePath,
                    const std::string& reason,
                    std::vector<RejectedConfig>& rejected) const;

    std::filesystem::path quarantineDirectory_;
};

} // namespace cloudguard
