#pragma once

#include "cloudguard/core/Models.h"
#include "cloudguard/json/Json.h"

#include <string>

namespace cloudguard {

bool requireStringField(const json::Json& resource,
                        const std::string& fileName,
                        const std::string& resourceType,
                        const std::string& field,
                        std::vector<InvalidResource>& invalidResources);

} // namespace cloudguard
