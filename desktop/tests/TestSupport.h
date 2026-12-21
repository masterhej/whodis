#pragma once

#include "SettingsStore.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <nuski/core/event_loop.h>
#include <nuski/core/fs.h>

namespace WhodisTest {

struct TestFailure final : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct TestCaseEntry {
    std::string name;
    std::function<void()> fn;
};

struct RunState {
    int checks = 0;
    int failures = 0;
};

inline std::vector<TestCaseEntry>& registry()
{
    static std::vector<TestCaseEntry> entries;
    return entries;
}

inline RunState& currentRunState()
{
    static RunState state;
    return state;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn)
    {
        registry().push_back(TestCaseEntry{name, std::move(fn)});
    }
};

inline void recordCheck(bool passed, const char* expr, const char* file, int line, bool fatal)
{
    ++currentRunState().checks;
    if (passed) {
        return;
    }
    ++currentRunState().failures;
    std::cerr << file << ":" << line << ": FAILED: " << expr << "\n";
    if (fatal) {
        throw TestFailure(std::string("REQUIRE failed: ") + expr);
    }
}

class TempSettingsGuard {
public:
    TempSettingsGuard()
        : previousOverride_(SettingsStore::overridePath())
        , dir_(std::filesystem::temp_directory_path() / ("whodis-test-" + nuski::core::uuidV4()))
        , settingsPath_(dir_ / "settings.json")
    {
        std::error_code ec;
        std::filesystem::create_directories(dir_, ec);
        SettingsStore::setOverridePath(settingsPath_);
    }

    ~TempSettingsGuard()
    {
        if (previousOverride_.has_value()) {
            SettingsStore::setOverridePath(*previousOverride_);
        } else {
            SettingsStore::resetOverridePath();
        }
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);
    }

    TempSettingsGuard(const TempSettingsGuard&) = delete;
    TempSettingsGuard& operator=(const TempSettingsGuard&) = delete;

    [[nodiscard]] const std::filesystem::path& dir() const noexcept { return dir_; }
    [[nodiscard]] const std::filesystem::path& settingsPath() const noexcept
    {
        return settingsPath_;
    }

private:
    std::optional<std::filesystem::path> previousOverride_;
    std::filesystem::path dir_;
    std::filesystem::path settingsPath_;
};

template <class Pred>
bool waitUntil(nuski::EventLoop& loop, Pred&& pred, int timeoutMs)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(timeoutMs, 0));
    while (true) {
        if (pred()) {
            return true;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return pred();
        }
        const auto remainingMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int sliceMs = static_cast<int>(std::min<std::int64_t>(std::max<std::int64_t>(remainingMs, 1), 10));
        loop.runOnce(sliceMs);
    }
}

inline int runAllTests()
{
    int failedCases = 0;
    for (const auto& entry : registry()) {
        const int beforeFailures = currentRunState().failures;
        try {
            entry.fn();
        } catch (const TestFailure&) {
            // Failure already recorded by recordCheck.
        } catch (const std::exception& ex) {
            ++currentRunState().failures;
            std::cerr << entry.name << ": UNCAUGHT EXCEPTION: " << ex.what() << "\n";
        } catch (...) {
            ++currentRunState().failures;
            std::cerr << entry.name << ": UNCAUGHT UNKNOWN EXCEPTION\n";
        }

        if (currentRunState().failures > beforeFailures) {
            ++failedCases;
            std::cerr << "[FAIL] " << entry.name << "\n";
        } else {
            std::cout << "[PASS] " << entry.name << "\n";
        }
    }

    std::cout << "Ran " << registry().size() << " test case(s), "
              << currentRunState().checks << " check(s), "
              << currentRunState().failures << " failure(s).\n";
    return failedCases == 0 && currentRunState().failures == 0 ? 0 : 1;
}

} // namespace WhodisTest

#define WHODIS_TEST_CONCAT_IMPL(a, b) a##b
#define WHODIS_TEST_CONCAT(a, b) WHODIS_TEST_CONCAT_IMPL(a, b)

#define TEST_CASE(name)                                                                            \
    static void WHODIS_TEST_CONCAT(whodis_test_fn_, __LINE__)();                                   \
    static const WhodisTest::Registrar WHODIS_TEST_CONCAT(whodis_test_reg_, __LINE__)(             \
        name, WHODIS_TEST_CONCAT(whodis_test_fn_, __LINE__));                                      \
    static void WHODIS_TEST_CONCAT(whodis_test_fn_, __LINE__)()

#define CHECK(expr)                                                                                \
    do {                                                                                           \
        WhodisTest::recordCheck(static_cast<bool>(expr), #expr, __FILE__, __LINE__, false);        \
    } while (false)

#define REQUIRE(expr)                                                                              \
    do {                                                                                           \
        WhodisTest::recordCheck(static_cast<bool>(expr), #expr, __FILE__, __LINE__, true);         \
    } while (false)

#define WHODIS_TEST_MAIN()                                                                         \
    int main() { return WhodisTest::runAllTests(); }
