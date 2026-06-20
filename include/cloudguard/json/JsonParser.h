#pragma once

#include "cloudguard/json/Json.h"

#include <stdexcept>
#include <string>

namespace cloudguard::json {

class ParseError : public std::runtime_error {
public:
    explicit ParseError(const std::string& message);
};

Json parse(const std::string& text);

} // namespace cloudguard::json
