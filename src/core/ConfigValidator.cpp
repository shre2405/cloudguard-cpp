#include "cloudguard/core/ConfigValidator.h"

namespace cloudguard {

bool requireStringField(const json::Json& resource,
                        const std::string& fileName,
                        const std::string& resourceType,
                        const std::string& field,
                        std::vector<InvalidResource>& invalidResources) {
    if (resource.contains(field) && resource[field].isString() && !resource[field].asString().empty()) {
        return true;
    }
    const std::string resourceId = resource["id"].asStringOr(resource["instance_id"].asStringOr(resource["arn"].asStringOr("")));
    invalidResources.push_back({
        fileName,
        resourceType,
        resourceId,
        field,
        "required string field is missing or empty",
        resource.dump(0)
    });
    return false;
}

} // namespace cloudguard
