#include "JsonUtil.h"

#include <algorithm>
#include <utility>

namespace {

unsigned char toLowerByte(char ch) noexcept
{
    const auto byte = static_cast<unsigned char>(ch);
    if (byte >= static_cast<unsigned char>('A') && byte <= static_cast<unsigned char>('Z')) {
        return static_cast<unsigned char>(byte - static_cast<unsigned char>('A')
                                          + static_cast<unsigned char>('a'));
    }
    return byte;
}

unsigned char toUpperByte(char ch) noexcept
{
    const auto byte = static_cast<unsigned char>(ch);
    if (byte >= static_cast<unsigned char>('a') && byte <= static_cast<unsigned char>('z')) {
        return static_cast<unsigned char>(byte - static_cast<unsigned char>('a')
                                          + static_cast<unsigned char>('A'));
    }
    return byte;
}

} // namespace

namespace JsonUtil {

std::optional<Value> parse(std::string_view text, std::string* error)
{
    nuski::core::ParseError parseError;
    auto parsed = Value::parse(text, error ? &parseError : nullptr);
    if (!parsed && error) {
        *error = parseError.message;
    }
    return parsed;
}

std::optional<Object> parseObject(std::string_view text, std::string* error)
{
    auto parsed = parse(text, error);
    if (!parsed) {
        return std::nullopt;
    }
    if (auto* object = parsed->getIf<Object>()) {
        return std::move(*object);
    }
    if (error) {
        *error = "JSON root is not an object";
    }
    return std::nullopt;
}

std::string toCompactJson(const Value& value)
{
    return value.serialize(0);
}

std::string toPrettyJson(const Value& value, unsigned indent)
{
    return value.serialize(indent == 0 ? 2 : indent);
}

bool isNull(const Value& value) noexcept
{
    return value.type() == Type::Null;
}

bool isBool(const Value& value) noexcept
{
    return value.type() == Type::Bool;
}

bool isInt64(const Value& value) noexcept
{
    return value.type() == Type::Int64;
}

bool isDouble(const Value& value) noexcept
{
    return value.type() == Type::Double;
}

bool isNumber(const Value& value) noexcept
{
    return value.type() == Type::Int64 || value.type() == Type::Double;
}

bool isString(const Value& value) noexcept
{
    return value.type() == Type::String;
}

bool isArray(const Value& value) noexcept
{
    return value.type() == Type::Array;
}

bool isObject(const Value& value) noexcept
{
    return value.type() == Type::Object;
}

std::optional<bool> asBool(const Value& value) noexcept
{
    if (const auto* flag = value.getIf<bool>()) {
        return *flag;
    }
    return std::nullopt;
}

std::optional<std::int64_t> asInt64(const Value& value) noexcept
{
    if (const auto* number = value.getIf<std::int64_t>()) {
        return *number;
    }
    return std::nullopt;
}

std::optional<double> asDouble(const Value& value) noexcept
{
    if (const auto* number = value.getIf<double>()) {
        return *number;
    }
    return std::nullopt;
}

std::optional<double> asNumber(const Value& value) noexcept
{
    if (const auto* number = value.getIf<double>()) {
        return *number;
    }
    if (const auto* integer = value.getIf<std::int64_t>()) {
        return static_cast<double>(*integer);
    }
    return std::nullopt;
}

std::optional<std::string_view> asString(const Value& value) noexcept
{
    if (const auto* text = value.getIf<std::string>()) {
        return std::string_view(*text);
    }
    return std::nullopt;
}

const Array* asArray(const Value& value) noexcept
{
    return value.getIf<Array>();
}

Array* asArray(Value& value) noexcept
{
    return value.getIf<Array>();
}

const Object* asObject(const Value& value) noexcept
{
    return value.getIf<Object>();
}

Object* asObject(Value& value) noexcept
{
    return value.getIf<Object>();
}

bool hasKey(const Object& object, std::string_view key) noexcept
{
    return find(object, key) != nullptr;
}

bool hasKey(const Value& value, std::string_view key) noexcept
{
    return find(value, key) != nullptr;
}

const Value* find(const Object& object, std::string_view key) noexcept
{
    const auto it = object.find(std::string(key));
    return it == object.end() ? nullptr : &it->second;
}

Value* find(Object& object, std::string_view key) noexcept
{
    const auto it = object.find(std::string(key));
    return it == object.end() ? nullptr : &it->second;
}

const Value* find(const Value& value, std::string_view key) noexcept
{
    const auto* object = asObject(value);
    return object ? find(*object, key) : nullptr;
}

Value* find(Value& value, std::string_view key) noexcept
{
    auto* object = asObject(value);
    return object ? find(*object, key) : nullptr;
}

std::optional<std::string> getString(const Object& object, std::string_view key)
{
    const auto* found = find(object, key);
    if (!found) {
        return std::nullopt;
    }
    if (const auto text = asString(*found)) {
        return std::string(*text);
    }
    return std::nullopt;
}

std::string getStringOr(const Object& object, std::string_view key, std::string_view fallback)
{
    return getString(object, key).value_or(std::string(fallback));
}

std::optional<bool> getBool(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asBool(*found) : std::nullopt;
}

bool getBoolOr(const Object& object, std::string_view key, bool fallback) noexcept
{
    return getBool(object, key).value_or(fallback);
}

std::optional<std::int64_t> getInt64(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asInt64(*found) : std::nullopt;
}

std::int64_t getInt64Or(const Object& object, std::string_view key,
                        std::int64_t fallback) noexcept
{
    return getInt64(object, key).value_or(fallback);
}

std::optional<double> getDouble(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asDouble(*found) : std::nullopt;
}

std::optional<double> getNumber(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asNumber(*found) : std::nullopt;
}

double getNumberOr(const Object& object, std::string_view key, double fallback) noexcept
{
    return getNumber(object, key).value_or(fallback);
}

const Array* getArray(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asArray(*found) : nullptr;
}

Array* getArray(Object& object, std::string_view key) noexcept
{
    auto* found = find(object, key);
    return found ? asArray(*found) : nullptr;
}

const Object* getObject(const Object& object, std::string_view key) noexcept
{
    const auto* found = find(object, key);
    return found ? asObject(*found) : nullptr;
}

Object* getObject(Object& object, std::string_view key) noexcept
{
    auto* found = find(object, key);
    return found ? asObject(*found) : nullptr;
}

std::vector<std::string> getStringList(const Object& object, std::string_view key)
{
    std::vector<std::string> items;
    const auto* array = getArray(object, key);
    if (!array) {
        return items;
    }
    items.reserve(array->size());
    for (const auto& entry : *array) {
        if (const auto text = asString(entry)) {
            items.emplace_back(*text);
        }
    }
    return items;
}

Object& ensureObject(Value& value)
{
    if (auto* existing = asObject(value)) {
        return *existing;
    }
    value = Value(Object{});
    return *value.getIf<Object>();
}

Object& ensureObject(Object& parent, std::string_view key)
{
    auto& slot = parent[std::string(key)];
    return ensureObject(slot);
}

Array& ensureArray(Value& value)
{
    if (auto* existing = asArray(value)) {
        return *existing;
    }
    value = Value(Array{});
    return *value.getIf<Array>();
}

Array& ensureArray(Object& parent, std::string_view key)
{
    auto& slot = parent[std::string(key)];
    return ensureArray(slot);
}

void set(Object& object, std::string_view key, Value value)
{
    object.insert_or_assign(std::string(key), std::move(value));
}

bool remove(Object& object, std::string_view key)
{
    return object.erase(std::string(key)) > 0;
}

bool remove(Value& value, std::string_view key)
{
    auto* object = asObject(value);
    return object ? remove(*object, key) : false;
}

void append(Array& array, Value value)
{
    array.push_back(std::move(value));
}

Value makeStringArray(const std::vector<std::string>& items)
{
    Array array;
    array.reserve(items.size());
    for (const auto& item : items) {
        array.emplace_back(item);
    }
    return Value(std::move(array));
}

bool isAsciiSpace(char ch) noexcept
{
    const auto byte = static_cast<unsigned char>(ch);
    return byte == ' ' || byte == '\t' || byte == '\n' || byte == '\r'
        || byte == '\f' || byte == '\v';
}

std::string toLowerAscii(std::string_view text)
{
    std::string result(text.size(), '\0');
    std::transform(text.begin(), text.end(), result.begin(), [](char ch) {
        return static_cast<char>(toLowerByte(ch));
    });
    return result;
}

std::string toUpperAscii(std::string_view text)
{
    std::string result(text.size(), '\0');
    std::transform(text.begin(), text.end(), result.begin(), [](char ch) {
        return static_cast<char>(toUpperByte(ch));
    });
    return result;
}

bool equalsIgnoreCaseAscii(std::string_view lhs, std::string_view rhs) noexcept
{
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        if (toLowerByte(lhs[i]) != toLowerByte(rhs[i])) {
            return false;
        }
    }
    return true;
}

bool startsWithIgnoreCaseAscii(std::string_view text, std::string_view prefix) noexcept
{
    if (text.size() < prefix.size()) {
        return false;
    }
    return equalsIgnoreCaseAscii(text.substr(0, prefix.size()), prefix);
}

std::string trimAscii(std::string_view text)
{
    std::size_t first = 0;
    while (first < text.size() && isAsciiSpace(text[first])) {
        ++first;
    }
    std::size_t last = text.size();
    while (last > first && isAsciiSpace(text[last - 1])) {
        --last;
    }
    return std::string(text.substr(first, last - first));
}

std::vector<std::string> splitAscii(std::string_view text, char delimiter,
                                    bool skipEmpty, bool trimParts)
{
    std::vector<std::string> result;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t pos = text.find(delimiter, start);
        const std::size_t end = (pos == std::string_view::npos) ? text.size() : pos;
        std::string part = trimParts ? trimAscii(text.substr(start, end - start))
                                     : std::string(text.substr(start, end - start));
        if (!skipEmpty || !part.empty()) {
            result.push_back(std::move(part));
        }
        if (pos == std::string_view::npos) {
            break;
        }
        start = pos + 1;
    }
    return result;
}

std::string joinStrings(const std::vector<std::string>& parts, std::string_view separator)
{
    std::string result;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) {
            result.append(separator);
        }
        result.append(parts[i]);
    }
    return result;
}

} // namespace JsonUtil
