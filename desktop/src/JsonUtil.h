#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nuski/core/json.h>

namespace JsonUtil {

using Value = nuski::core::JsonValue;
using Object = nuski::core::JsonValue::Object;
using Array = nuski::core::JsonValue::Array;
using Type = nuski::core::JsonValue::Type;

// Parsing and serialization
std::optional<Value> parse(std::string_view text, std::string* error = nullptr);
std::optional<Object> parseObject(std::string_view text, std::string* error = nullptr);
std::string toCompactJson(const Value& value);
std::string toPrettyJson(const Value& value, unsigned indent = 2);

// Type predicates
bool isNull(const Value& value) noexcept;
bool isBool(const Value& value) noexcept;
bool isInt64(const Value& value) noexcept;
bool isDouble(const Value& value) noexcept;
bool isNumber(const Value& value) noexcept;
bool isString(const Value& value) noexcept;
bool isArray(const Value& value) noexcept;
bool isObject(const Value& value) noexcept;

// Strict typed value getters
std::optional<bool> asBool(const Value& value) noexcept;
std::optional<std::int64_t> asInt64(const Value& value) noexcept;
std::optional<double> asDouble(const Value& value) noexcept;
std::optional<double> asNumber(const Value& value) noexcept;
std::optional<std::string_view> asString(const Value& value) noexcept;
const Array* asArray(const Value& value) noexcept;
Array* asArray(Value& value) noexcept;
const Object* asObject(const Value& value) noexcept;
Object* asObject(Value& value) noexcept;

// Object lookup helpers (distinguishing missing/null vs typed values)
bool hasKey(const Object& object, std::string_view key) noexcept;
bool hasKey(const Value& value, std::string_view key) noexcept;
const Value* find(const Object& object, std::string_view key) noexcept;
Value* find(Object& object, std::string_view key) noexcept;
const Value* find(const Value& value, std::string_view key) noexcept;
Value* find(Value& value, std::string_view key) noexcept;

std::optional<std::string> getString(const Object& object, std::string_view key);
std::string getStringOr(const Object& object, std::string_view key,
                        std::string_view fallback = {});
std::optional<bool> getBool(const Object& object, std::string_view key) noexcept;
bool getBoolOr(const Object& object, std::string_view key, bool fallback = false) noexcept;
std::optional<std::int64_t> getInt64(const Object& object, std::string_view key) noexcept;
std::int64_t getInt64Or(const Object& object, std::string_view key,
                        std::int64_t fallback = 0) noexcept;
std::optional<double> getDouble(const Object& object, std::string_view key) noexcept;
std::optional<double> getNumber(const Object& object, std::string_view key) noexcept;
double getNumberOr(const Object& object, std::string_view key, double fallback = 0.0) noexcept;
const Array* getArray(const Object& object, std::string_view key) noexcept;
Array* getArray(Object& object, std::string_view key) noexcept;
const Object* getObject(const Object& object, std::string_view key) noexcept;
Object* getObject(Object& object, std::string_view key) noexcept;
std::vector<std::string> getStringList(const Object& object, std::string_view key);

// Object and array mutation helpers
Object& ensureObject(Value& value);
Object& ensureObject(Object& parent, std::string_view key);
Array& ensureArray(Value& value);
Array& ensureArray(Object& parent, std::string_view key);
void set(Object& object, std::string_view key, Value value);
bool remove(Object& object, std::string_view key);
bool remove(Value& value, std::string_view key);
void append(Array& array, Value value);
Value makeStringArray(const std::vector<std::string>& items);

// Safe unsigned-char ASCII helpers
bool isAsciiSpace(char ch) noexcept;
std::string toLowerAscii(std::string_view text);
std::string toUpperAscii(std::string_view text);
bool equalsIgnoreCaseAscii(std::string_view lhs, std::string_view rhs) noexcept;
bool startsWithIgnoreCaseAscii(std::string_view text, std::string_view prefix) noexcept;
std::string trimAscii(std::string_view text);
std::vector<std::string> splitAscii(std::string_view text, char delimiter,
                                    bool skipEmpty = true, bool trimParts = false);
std::string joinStrings(const std::vector<std::string>& parts, std::string_view separator);

} // namespace JsonUtil
