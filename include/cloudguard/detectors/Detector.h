#pragma once

#include "cloudguard/core/AssetInventory.h"
#include "cloudguard/core/Models.h"
#include "cloudguard/core/RuleCatalog.h"

#include <memory>

namespace cloudguard {

class Detector {
public:
    virtual ~Detector() = default;
    virtual std::string id() const = 0;
    virtual std::vector<Finding> detect(const AssetInventory& inventory, const RuleCatalog& catalog) const = 0;
};

std::vector<std::unique_ptr<Detector>> defaultDetectors();

} // namespace cloudguard
