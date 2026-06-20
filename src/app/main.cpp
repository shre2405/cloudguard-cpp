#include "cloudguard/core/AssetInventory.h"
#include "cloudguard/core/ConfigIngestor.h"
#include "cloudguard/core/JsonReportWriter.h"
#include "cloudguard/core/Normalizer.h"
#include "cloudguard/core/RiskScorer.h"
#include "cloudguard/core/RuleCatalog.h"
#include "cloudguard/detectors/Detector.h"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

struct CliOptions {
    std::filesystem::path input = ".";
    std::filesystem::path output = "cloudguard-report.json";
    std::filesystem::path rules;
    std::filesystem::path quarantine = "quarantine";
};

void printUsage() {
    std::cout << "CloudGuard-Cpp local cloud network posture analyzer\n"
              << "Usage: cloudguard --input <dir> [--rules rules.json] [--output report.json] [--quarantine dir]\n";
}

CliOptions parseArgs(int argc, char** argv) {
    CliOptions options;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto requireValue = [&](const std::string& flag) -> std::filesystem::path {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for " + flag);
            }
            return argv[++i];
        };
        if (arg == "--input") options.input = requireValue(arg);
        else if (arg == "--output") options.output = requireValue(arg);
        else if (arg == "--rules") options.rules = requireValue(arg);
        else if (arg == "--quarantine") options.quarantine = requireValue(arg);
        else if (arg == "--help" || arg == "-h") {
            printUsage();
            std::exit(0);
        } else {
            throw std::runtime_error("unknown argument: " + arg);
        }
    }
    return options;
}

} // namespace

int main(int argc, char** argv) {
    try {
        const CliOptions options = parseArgs(argc, argv);

        std::vector<cloudguard::RejectedConfig> rejected;
        cloudguard::ConfigIngestor ingestor(options.quarantine);
        const auto documents = ingestor.ingestDirectory(options.input, rejected);

        cloudguard::Normalizer normalizer;
        auto normalized = normalizer.normalize(documents, std::move(rejected));
        cloudguard::AssetInventory inventory(std::move(normalized));
        const auto catalog = cloudguard::RuleCatalog::load(options.rules);
        cloudguard::RiskScorer scorer(catalog);

        std::vector<cloudguard::Finding> findings;
        for (const auto& detector : cloudguard::defaultDetectors()) {
            auto detected = detector->detect(inventory, catalog);
            for (auto& finding : detected) {
                scorer.score(finding);
                findings.push_back(std::move(finding));
            }
        }

        cloudguard::JsonReportWriter writer;
        writer.write(options.output, inventory.config(), catalog, findings);
        std::cout << "CloudGuard-Cpp analyzed " << options.input.string() << "\n"
                  << "Findings: " << findings.size() << "\n"
                  << "Report: " << options.output.string() << "\n"
                  << "Rejected configs: " << inventory.config().rejectedConfigs.size() << "\n";
        return findings.empty() ? 0 : 2;
    } catch (const std::exception& error) {
        std::cerr << "cloudguard: " << error.what() << "\n";
        printUsage();
        return 1;
    }
}
