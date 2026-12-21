#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nuski/core/json.h>

class SettingsStore {
public:
    static constexpr std::int64_t SchemaVersion = 1;
    static constexpr std::string_view AdvancedOptionsKey = "advanced/options";

    SettingsStore();
    explicit SettingsStore(std::filesystem::path filePath);

    static std::filesystem::path defaultPath();
    static std::filesystem::path activePath();
    static std::optional<std::filesystem::path> overridePath();
    static void setOverridePath(std::filesystem::path path);
    static void resetOverridePath();

    static void sanitizeAdvancedOptions(nuski::core::JsonValue& options);

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    bool reload();
    bool flush(std::string* error = nullptr);
    void clear();

    [[nodiscard]] bool contains(std::string_view key) const noexcept;
    [[nodiscard]] std::optional<nuski::core::JsonValue> getValue(std::string_view key) const;
    [[nodiscard]] std::optional<std::string> getString(std::string_view key) const;
    [[nodiscard]] std::string getString(std::string_view key, std::string_view fallback) const;
    [[nodiscard]] std::optional<bool> getBool(std::string_view key) const noexcept;
    [[nodiscard]] bool getBool(std::string_view key, bool fallback) const noexcept;
    [[nodiscard]] std::optional<std::int64_t> getInt64(std::string_view key) const noexcept;
    [[nodiscard]] std::int64_t getInt64(std::string_view key, std::int64_t fallback) const noexcept;
    [[nodiscard]] std::optional<double> getDouble(std::string_view key) const noexcept;
    [[nodiscard]] std::vector<std::string> getStringList(std::string_view key) const;
    [[nodiscard]] std::optional<nuski::core::JsonValue> getAdvancedOptions() const;

    void setValue(std::string_view key, nuski::core::JsonValue value);
    void setString(std::string_view key, std::string_view value);
    void setBool(std::string_view key, bool value);
    void setInt64(std::string_view key, std::int64_t value);
    void setDouble(std::string_view key, double value);
    void setStringList(std::string_view key, const std::vector<std::string>& values);
    void setAdvancedOptions(nuski::core::JsonValue options);

    bool remove(std::string_view key);

private:
    void sanitizeStoredAdvancedOptions();

    std::filesystem::path path_;
    nuski::core::JsonValue::Object values_;
};
