#pragma once

#include <map>
#include <string>
#include <variant>
#include <vector>

namespace cloudguard::json {

class Json {
public:
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json>;
    using Value = std::variant<std::nullptr_t, bool, double, std::string, Array, Object>;

    Json();
    Json(std::nullptr_t);
    Json(bool value);
    Json(int value);
    Json(double value);
    Json(const char* value);
    Json(std::string value);
    Json(Array value);
    Json(Object value);

    bool isNull() const;
    bool isBool() const;
    bool isNumber() const;
    bool isString() const;
    bool isArray() const;
    bool isObject() const;

    bool asBool(bool fallback = false) const;
    double asNumber(double fallback = 0.0) const;
    int asInt(int fallback = 0) const;
    const std::string& asString() const;
    std::string asStringOr(std::string fallback) const;
    const Array& asArray() const;
    const Object& asObject() const;

    bool contains(const std::string& key) const;
    const Json& at(const std::string& key) const;
    const Json& operator[](const std::string& key) const;

    std::string dump(int indent = 2) const;

private:
    Value value_;
};

const Json& nullJson();
std::string escapeString(const std::string& input);

} // namespace cloudguard::json
