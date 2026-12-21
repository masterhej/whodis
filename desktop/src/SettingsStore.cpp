#include "SettingsStore.h"

#include "JsonUtil.h"

#include <fstream>
#include <mutex>
#include <sstream>
#include <system_error>
#include <utility>

#include <nuski/core/fs.h>

namespace {

struct OverridePathState {
    std::mutex mutex;
    std::optional<std::filesystem::path> path;
};

OverridePathState& overrideState()
{
    static OverridePathState state;
    return state;
}

std::optional<std::string> readTextFile(const std::filesystem::path& filePath)
{
    std::ifstream input(filePath, std::ios::binary);
    if (!input.is_open()) {
        return std::nullopt;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    if (input.bad()) {
        return std::nullopt;
    }
    return buffer.str();
}

} // namespace

SettingsStore::SettingsStore()
    : SettingsStore(activePath())
{
}

SettingsStore::SettingsStore(std::filesystem::path filePath)
    : path_(std::move(filePath))
{
    reload();
}

std::filesystem::path SettingsStore::defaultPath()
{
    return nuski::core::StandardPaths::configDir() / "Cyberbrand" / "Whodis" / "settings.json";
}

std::filesystem::path SettingsStore::activePath()
{
    auto& state = overrideState();
    std::lock_guard lock(state.mutex);
    if (state.path.has_value() && !state.path->empty()) {
        return *state.path;
    }
    return defaultPath();
}

std::optional<std::filesystem::path> SettingsStore::overridePath()
{
    auto& state = overrideState();
    std::lock_guard lock(state.mutex);
    return state.path;
}

void SettingsStore::setOverridePath(std::filesystem::path path)
{
    auto& state = overrideState();
    std::lock_guard lock(state.mutex);
    state.path = std::move(path);
}

void SettingsStore::resetOverridePath()
{
    auto& state = overrideState();
    std::lock_guard lock(state.mutex);
    state.path.reset();
}

void SettingsStore::sanitizeAdvancedOptions(nuski::core::JsonValue& options)
{
    auto* root = JsonUtil::asObject(options);
    if (!root) {
        return;
    }
    JsonUtil::remove(*root, "network_policy");
    JsonUtil::remove(*root, "enrichments");
    JsonUtil::remove(*root, "refresh_bootstrap");
    if (auto* investigation = JsonUtil::getObject(*root, "investigation")) {
        JsonUtil::remove(*investigation, "enrichments");
    }
}

bool SettingsStore::reload()
{
    const auto text = readTextFile(path_);
    if (!text.has_value()) {
        return false;
    }
    auto root = JsonUtil::parseObject(*text);
    if (!root.has_value()) {
        return false;
    }
    const auto version = JsonUtil::getInt64(*root, "schema_version");
    if (!version.has_value() || *version != SchemaVersion) {
        return false;
    }
    const auto* stored = JsonUtil::getObject(*root, "values");
    if (!stored) {
        return false;
    }
    JsonUtil::Object nextValues = *stored;
    if (auto* options = JsonUtil::find(nextValues, AdvancedOptionsKey)) {
        sanitizeAdvancedOptions(*options);
    }
    values_ = std::move(nextValues);
    return true;
}

bool SettingsStore::flush(std::string* error)
{
    sanitizeStoredAdvancedOptions();

    const auto parentDir = path_.parent_path();
    if (!parentDir.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parentDir, ec);
        if (ec) {
            if (error) {
                *error = "Could not create settings directory: " + ec.message();
            }
            return false;
        }
    }

    JsonUtil::Object root;
    JsonUtil::set(root, "schema_version", SchemaVersion);
    JsonUtil::set(root, "values", values_);

    std::string payload;
    try {
        payload = JsonUtil::toPrettyJson(JsonUtil::Value(std::move(root)), 2);
        payload.push_back('\n');
    } catch (const std::exception& ex) {
        if (error) {
            *error = ex.what();
        }
        return false;
    }

    return nuski::core::AtomicFile::write(path_, payload, error, true);
}

void SettingsStore::clear()
{
    values_.clear();
}

bool SettingsStore::contains(std::string_view key) const noexcept
{
    return JsonUtil::hasKey(values_, key);
}

std::optional<nuski::core::JsonValue> SettingsStore::getValue(std::string_view key) const
{
    const auto* found = JsonUtil::find(values_, key);
    if (!found) {
        return std::nullopt;
    }
    return *found;
}

std::optional<std::string> SettingsStore::getString(std::string_view key) const
{
    return JsonUtil::getString(values_, key);
}

std::string SettingsStore::getString(std::string_view key, std::string_view fallback) const
{
    return JsonUtil::getStringOr(values_, key, fallback);
}

std::optional<bool> SettingsStore::getBool(std::string_view key) const noexcept
{
    return JsonUtil::getBool(values_, key);
}

bool SettingsStore::getBool(std::string_view key, bool fallback) const noexcept
{
    return JsonUtil::getBoolOr(values_, key, fallback);
}

std::optional<std::int64_t> SettingsStore::getInt64(std::string_view key) const noexcept
{
    return JsonUtil::getInt64(values_, key);
}

std::int64_t SettingsStore::getInt64(std::string_view key, std::int64_t fallback) const noexcept
{
    return JsonUtil::getInt64Or(values_, key, fallback);
}

std::optional<double> SettingsStore::getDouble(std::string_view key) const noexcept
{
    return JsonUtil::getDouble(values_, key);
}

std::vector<std::string> SettingsStore::getStringList(std::string_view key) const
{
    return JsonUtil::getStringList(values_, key);
}

std::optional<nuski::core::JsonValue> SettingsStore::getAdvancedOptions() const
{
    auto value = getValue(AdvancedOptionsKey);
    if (!value.has_value() || !JsonUtil::isObject(*value)) {
        return std::nullopt;
    }
    sanitizeAdvancedOptions(*value);
    return value;
}

void SettingsStore::setValue(std::string_view key, nuski::core::JsonValue value)
{
    if (key == AdvancedOptionsKey) {
        sanitizeAdvancedOptions(value);
    }
    JsonUtil::set(values_, key, std::move(value));
}

void SettingsStore::setString(std::string_view key, std::string_view value)
{
    JsonUtil::set(values_, key, JsonUtil::Value(value));
}

void SettingsStore::setBool(std::string_view key, bool value)
{
    JsonUtil::set(values_, key, JsonUtil::Value(value));
}

void SettingsStore::setInt64(std::string_view key, std::int64_t value)
{
    JsonUtil::set(values_, key, JsonUtil::Value(value));
}

void SettingsStore::setDouble(std::string_view key, double value)
{
    JsonUtil::set(values_, key, JsonUtil::Value(value));
}

void SettingsStore::setStringList(std::string_view key, const std::vector<std::string>& values)
{
    JsonUtil::set(values_, key, JsonUtil::makeStringArray(values));
}

void SettingsStore::setAdvancedOptions(nuski::core::JsonValue options)
{
    sanitizeAdvancedOptions(options);
    JsonUtil::set(values_, AdvancedOptionsKey, std::move(options));
}

bool SettingsStore::remove(std::string_view key)
{
    return JsonUtil::remove(values_, key);
}

void SettingsStore::sanitizeStoredAdvancedOptions()
{
    if (auto* options = JsonUtil::find(values_, AdvancedOptionsKey)) {
        sanitizeAdvancedOptions(*options);
    }
}
