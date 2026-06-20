#include "cloudguard/json/JsonParser.h"

#include <cctype>
#include <sstream>

namespace cloudguard::json {

ParseError::ParseError(const std::string& message) : std::runtime_error(message) {}

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    Json parseDocument() {
        skipWhitespace();
        Json value = parseValue();
        skipWhitespace();
        if (!eof()) {
            fail("unexpected trailing content");
        }
        return value;
    }

private:
    Json parseValue() {
        skipWhitespace();
        if (eof()) fail("unexpected end of input");
        const char ch = peek();
        if (ch == '"') return Json(parseString());
        if (ch == '{') return parseObject();
        if (ch == '[') return parseArray();
        if (ch == 't') return parseLiteral("true", Json(true));
        if (ch == 'f') return parseLiteral("false", Json(false));
        if (ch == 'n') return parseLiteral("null", Json(nullptr));
        if (ch == '-' || std::isdigit(static_cast<unsigned char>(ch))) return Json(parseNumber());
        fail("unexpected token");
        return {};
    }

    Json parseLiteral(const std::string& literal, Json value) {
        if (text_.compare(pos_, literal.size(), literal) != 0) {
            fail("invalid literal");
        }
        pos_ += literal.size();
        return value;
    }

    Json parseObject() {
        consume('{');
        Json::Object object;
        skipWhitespace();
        if (tryConsume('}')) return Json(object);
        while (true) {
            skipWhitespace();
            if (peek() != '"') fail("object keys must be strings");
            std::string key = parseString();
            skipWhitespace();
            consume(':');
            object[key] = parseValue();
            skipWhitespace();
            if (tryConsume('}')) break;
            consume(',');
        }
        return Json(object);
    }

    Json parseArray() {
        consume('[');
        Json::Array array;
        skipWhitespace();
        if (tryConsume(']')) return Json(array);
        while (true) {
            array.push_back(parseValue());
            skipWhitespace();
            if (tryConsume(']')) break;
            consume(',');
        }
        return Json(array);
    }

    std::string parseString() {
        consume('"');
        std::string out;
        while (!eof()) {
            char ch = advance();
            if (ch == '"') return out;
            if (ch == '\\') {
                if (eof()) fail("unterminated escape sequence");
                char escaped = advance();
                switch (escaped) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: fail("unsupported escape sequence");
                }
            } else {
                out.push_back(ch);
            }
        }
        fail("unterminated string");
        return {};
    }

    double parseNumber() {
        const size_t start = pos_;
        if (peek() == '-') advance();
        while (!eof() && std::isdigit(static_cast<unsigned char>(peek()))) advance();
        if (!eof() && peek() == '.') {
            advance();
            while (!eof() && std::isdigit(static_cast<unsigned char>(peek()))) advance();
        }
        if (!eof() && (peek() == 'e' || peek() == 'E')) {
            advance();
            if (!eof() && (peek() == '+' || peek() == '-')) advance();
            while (!eof() && std::isdigit(static_cast<unsigned char>(peek()))) advance();
        }
        return std::stod(text_.substr(start, pos_ - start));
    }

    void skipWhitespace() {
        while (!eof() && std::isspace(static_cast<unsigned char>(peek()))) ++pos_;
    }

    bool tryConsume(char expected) {
        if (!eof() && peek() == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    void consume(char expected) {
        if (!tryConsume(expected)) {
            std::ostringstream message;
            message << "expected '" << expected << "'";
            fail(message.str());
        }
    }

    char peek() const { return text_[pos_]; }
    char advance() { return text_[pos_++]; }
    bool eof() const { return pos_ >= text_.size(); }

    [[noreturn]] void fail(const std::string& message) const {
        std::ostringstream out;
        out << "JSON parse error at byte " << pos_ << ": " << message;
        throw ParseError(out.str());
    }

    const std::string& text_;
    size_t pos_ = 0;
};

Json parse(const std::string& text) {
    return Parser(text).parseDocument();
}

} // namespace cloudguard::json
