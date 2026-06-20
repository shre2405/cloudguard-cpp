#pragma once

#include "cloudguard/core/Models.h"
#include "cloudguard/core/RuleCatalog.h"

namespace cloudguard {

class RiskScorer {
public:
    explicit RiskScorer(const RuleCatalog& catalog);
    void score(Finding& finding) const;

private:
    const RuleCatalog& catalog_;
};

} // namespace cloudguard
