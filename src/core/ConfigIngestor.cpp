#include "cloudguard/core/ConfigIngestor.h"

#include "cloudguard/json/JsonParser.h"

#include <fstream>
#include <sstream>

namespace cloudguard {

ConfigIngestor::ConfigIngestor(std::filesystem::path quarantineDirectory)
    : quarantineDirectory_(std::move(quarantineDirectory)) {}

std::map<std::string, json::Json> ConfigIngestor::ingestDirectory(
    const std::filesystem::path& inputDirectory,
    std::vector<RejectedConfig>& rejected) const {
    static const std::vector<std::string> required = {
        "security_groups.json", "route_tables.json", "subnets.json", "instances.json", "load_balancers.json"
    };

    std::map<std::string, json::Json> documents;
    for (const auto& fileName : required) {
        const auto path = inputDirectory / fileName;
        documents[fileName] = ingestFile(path, rejected);
    }
    return documents;
}

json::Json ConfigIngestor::ingestFile(const std::filesystem::path& filePath,
                                      std::vector<RejectedConfig>& rejected) const {
    if (!std::filesystem::exists(filePath)) {
        quarantine(filePath, "file is missing", rejected);
        return json::Json::Array{};
    }

    std::ifstream input(filePath);
    if (!input) {
        quarantine(filePath, "file could not be opened", rejected);
        return json::Json::Array{};
    }

    std::ostringstream buffer;
    buffer << input.rdbuf();
    try {
        return json::parse(buffer.str());
    } catch (const std::exception& error) {
        quarantine(filePath, error.what(), rejected);
        return json::Json::Array{};
    }
}

void ConfigIngestor::quarantine(const std::filesystem::path& filePath,
                                const std::string& reason,
                                std::vector<RejectedConfig>& rejected) const {
    std::filesystem::create_directories(quarantineDirectory_);
    const auto quarantinePath = quarantineDirectory_ / (filePath.filename().string() + ".rejected");
    if (std::filesystem::exists(filePath)) {
        std::filesystem::copy_file(filePath, quarantinePath, std::filesystem::copy_options::overwrite_existing);
    } else {
        std::ofstream marker(quarantinePath);
        marker << "Missing expected input: " << filePath.string() << "\n";
    }
    rejected.push_back({filePath.filename().string(), reason, quarantinePath.string()});
}

} // namespace cloudguard
