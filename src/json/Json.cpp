#include "cloudguard/json/Json.h"

#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace cloudguard::json {

Json::Json() : value_(nullptr) {}
Json::Json(std::nullptr_t) : value_(nullptr) {}
Json::Json(bool value) : value_(value) {}
Json::Json(int value) : value_(static_cast<double>(value)) {}
Json::Json(double value) : value_(value) {}
Json::Json(const char* value) : value_(std::string(value)) {}
Json::Json(std::string value) : value_(std::move(value)) {}
Json::Json(Array value) : value_(std::move(value)) {}
Json::Json(Object value) : value_(std::move(value)) {}

bool Json::isNull() const { return std::holds_alternative<std::nullptr_t>(value_); }
bool Json::isBool() const { return std::holds_alternative<bool>(value_); }
bool Json::isNumber() const { return std::holds_alternative<double>(value_); }
bool Json::isString() const { return std::holds_alternative<std::string>(value_); }
bool Json::isArray() const { return std::holds_alternative<Array>(value_); }
bool Json::isObject() const { return std::holds_alternative<Object>(value_); }

bool Json::asBool(bool fallback) const { return isBool() ? std::get<bool>(value_) : fallback; }
double Json::asNumber(double fallback) const { return isNumber() ? std::get<double>(value_) : fallback; }
int Json::asInt(int fallback) const { return isNumber() ? static_cast<int>(std::get<double>(value_)) : fallback; }

const std::string& Json::asString() const {
    if (!isString()) {
        throw std::runtime_error("JSON value is not a string");
    }
    return std::get<std::string>(value_);
}

std::string Json::asStringOr(std::string fallback) const {
    return isString() ? std::get<std::string>(value_) : std::move(fallback);
}

const Json::Array& Json::asArray() const {
    if (!isArray()) {
        throw std::runtime_error("JSON value is not an array");
    }
    return std::get<Array>(value_);
}

const Json::Object& Json::asObject() const {
    if (!isObject()) {
        throw std::runtime_error("JSON value is not an object");
    }
    return std::get<Object>(value_);
}

bool Json::contains(const std::string& key) const {
    if (!isObject()) {
        return false;
    }
    return std::get<Object>(value_).find(key) != std::get<Object>(value_).end();
}

const Json& Json::at(const std::string& key) const {
    if (!isObject()) {
        return nullJson();
    }
    const auto& object = std::get<Object>(value_);
    auto it = object.find(key);
    return it == object.end() ? nullJson() : it->second;
}

const Json& Json::operator[](const std::string& key) const {
    return at(key);
}

const Json& nullJson() {
    static const Json value;
    return value;
}

std::string escapeString(const std::string& input) {
    std::ostringstream out;
    for (char ch : input) {
        switch (ch) {
        case '\\': out << "\\\\"; break;
        case '"': out << "\\\""; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default: out << ch; break;
        }
    }
    return out.str();
}

static void dumpInto(const Json& value, std::ostringstream& out, int indent, int depth) {
    const std::string pad(static_cast<size_t>(depth * indent), ' ');
    const std::string childPad(static_cast<size_t>((depth + 1) * indent), ' ');
    if (value.isNull()) {
        out << "null";
    } else if (value.isBool()) {
        out << (value.asBool() ? "true" : "false");
    } else if (value.isNumber()) {
        out << std::setprecision(15) << value.asNumber();
    } else if (value.isString()) {
        out << '"' << escapeString(value.asString()) << '"';
    } else if (value.isArray()) {
        out << "[";
        const auto& array = value.asArray();
        for (size_t i = 0; i < array.size(); ++i) {
            out << (indent > 0 ? "\n" + childPad : "");
            dumpInto(array[i], out, indent, depth + 1);
            if (i + 1 < array.size()) out << ",";
        }
        out << (indent > 0 && !array.empty() ? "\n" + pad : "") << "]";
    } else {
        out << "{";
        const auto& object = value.asObject();
        size_t i = 0;
        for (const auto& pair : object) {
            out << (indent > 0 ? "\n" + childPad : "");
            out << '"' << escapeString(pair.first) << '"' << (indent > 0 ? ": " : ":");
            dumpInto(pair.second, out, indent, depth + 1);
            if (++i < object.size()) out << ",";
        }
        out << (indent > 0 && !object.empty() ? "\n" + pad : "") << "}";
    }
}

std::string Json::dump(int indent) const {
    std::ostringstream out;
    dumpInto(*this, out, indent, 0);
    return out.str();
}

} // namespace cloudguard::json
