#include "EmbeddedResources.h"
#include "ExternalLinks.h"
#include "JsonUtil.h"
#include "SettingsStore.h"
#include "TestSupport.h"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <nuski/core/event_loop.h>
#include <nuski/core/theme.h>
#include <nuski/core/weak_ref.h>
#include <nuski/gfx/font.h>
#include <nuski/ui/controls.h>
#include <nuski/ui/layout.h>
#include <nuski/ui/overlays.h>
#include <nuski/ui/text_controls.h>
#include <nuski/ui/ui_context.h>
#include <nuski/window/input.h>

namespace {

std::optional<nuski::gfx::FontFace> loadAnySystemFont()
{
    if (const auto sysFont = nuski::gfx::defaultSystemFont()) {
        if (auto loaded = nuski::gfx::FontFace::loadFile(sysFont->path, sysFont->face_index)) {
            return loaded;
        }
    }
    for (const auto& candidate : nuski::gfx::discoverSystemFonts()) {
        if (auto loaded = nuski::gfx::FontFace::loadFile(candidate.path, candidate.face_index)) {
            return loaded;
        }
    }
    return std::nullopt;
}

struct ScopedExternalLinkHooks {
    ~ScopedExternalLinkHooks()
    {
        ExternalLinks::setLauncherHookForTesting({});
        ExternalLinks::setOpenFailureHandlerForTesting({});
        ExternalLinks::setDefaultHostContext({});
    }
};

class ScopedCerrCapture {
public:
    ScopedCerrCapture()
        : previous_(std::cerr.rdbuf(stream_.rdbuf()))
    {
    }

    ~ScopedCerrCapture()
    {
        std::cerr.rdbuf(previous_);
    }

    ScopedCerrCapture(const ScopedCerrCapture&) = delete;
    ScopedCerrCapture& operator=(const ScopedCerrCapture&) = delete;

    [[nodiscard]] std::string text() const { return stream_.str(); }

private:
    std::ostringstream stream_;
    std::streambuf* previous_ = nullptr;
};

} // namespace

TEST_CASE("EmbeddedResources: catalog, all 9 help topics, and PNG icon header")
{
    const auto catalogText = WhodisResources::helpFile("catalog.json");
    REQUIRE(catalogText.has_value());
    CHECK(!catalogText->empty());

    std::string parseError;
    const auto catalog = JsonUtil::parseObject(*catalogText, &parseError);
    REQUIRE(catalog.has_value());

    const auto* topics = JsonUtil::getArray(*catalog, "topics");
    REQUIRE(topics != nullptr);
    REQUIRE(topics->size() == 9);

    for (const auto& entry : *topics) {
        const auto* obj = JsonUtil::asObject(entry);
        REQUIRE(obj != nullptr);
        const auto relPath = JsonUtil::getString(*obj, "file");
        REQUIRE(relPath.has_value());
        const auto topicBody = WhodisResources::helpFile(*relPath);
        REQUIRE(topicBody.has_value());
        CHECK(!topicBody->empty());
        CHECK(topicBody->find('#') != std::string_view::npos);
    }

    CHECK(!WhodisResources::helpFile("topics/does-not-exist.md").has_value());

    const auto png = WhodisResources::appIconPng();
    REQUIRE(png.size() >= 8);
    constexpr std::array<std::uint8_t, 8> kPngSig{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a};
    for (std::size_t i = 0; i < kPngSig.size(); ++i) {
        CHECK(png[i] == kPngSig[i]);
    }
}

TEST_CASE("JsonUtil: strict typing, mutation, serialization, and ASCII helpers")
{
    JsonUtil::Object obj;
    JsonUtil::set(obj, "null_val", JsonUtil::Value(nullptr));
    JsonUtil::set(obj, "bool_val", JsonUtil::Value(true));
    JsonUtil::set(obj, "int_val", JsonUtil::Value(std::int64_t{42}));
    JsonUtil::set(obj, "dbl_val", JsonUtil::Value(3.5));
    JsonUtil::set(obj, "str_val", JsonUtil::Value("hello"));
    JsonUtil::set(obj, "arr_val", JsonUtil::makeStringArray({"a", "b"}));

    auto& nested = JsonUtil::ensureObject(obj, "nested");
    JsonUtil::set(nested, "flag", JsonUtil::Value(false));

    CHECK(JsonUtil::hasKey(obj, "null_val"));
    CHECK(!JsonUtil::hasKey(obj, "missing"));
    CHECK(JsonUtil::isNull(*JsonUtil::find(obj, "null_val")));

    CHECK(!JsonUtil::getString(obj, "null_val").has_value());
    CHECK(!JsonUtil::getString(obj, "int_val").has_value());
    CHECK(JsonUtil::getString(obj, "str_val") == std::optional<std::string>("hello"));
    CHECK(JsonUtil::getStringOr(obj, "missing", "fallback") == "fallback");

    CHECK(JsonUtil::getBool(obj, "bool_val") == std::optional<bool>(true));
    CHECK(!JsonUtil::getBool(obj, "int_val").has_value());
    CHECK(!JsonUtil::getBool(obj, "str_val").has_value());

    CHECK(JsonUtil::getInt64(obj, "int_val") == std::optional<std::int64_t>(42));
    CHECK(!JsonUtil::getInt64(obj, "dbl_val").has_value());
    CHECK(!JsonUtil::getInt64(obj, "bool_val").has_value());

    CHECK(JsonUtil::getDouble(obj, "dbl_val") == std::optional<double>(3.5));
    CHECK(!JsonUtil::getDouble(obj, "int_val").has_value());
    CHECK(JsonUtil::getNumber(obj, "int_val") == std::optional<double>(42.0));
    CHECK(JsonUtil::getNumber(obj, "dbl_val") == std::optional<double>(3.5));

    const auto list = JsonUtil::getStringList(obj, "arr_val");
    REQUIRE(list.size() == 2);
    CHECK(list[0] == "a");
    CHECK(list[1] == "b");

    const std::string compact = JsonUtil::toCompactJson(JsonUtil::Value(obj));
    const std::string pretty = JsonUtil::toPrettyJson(JsonUtil::Value(obj), 2);
    CHECK(pretty.find('\n') != std::string::npos);
    const auto reparsed = JsonUtil::parseObject(compact);
    REQUIRE(reparsed.has_value());
    CHECK(JsonUtil::getInt64(*reparsed, "int_val") == std::optional<std::int64_t>(42));

    CHECK(JsonUtil::remove(obj, "null_val"));
    CHECK(!JsonUtil::remove(obj, "null_val"));

    CHECK(JsonUtil::toLowerAscii("AbC-123_\xc3\xa9") == "abc-123_\xc3\xa9");
    CHECK(JsonUtil::toUpperAscii("AbC-123_\xc3\xa9") == "ABC-123_\xc3\xa9");
    CHECK(JsonUtil::equalsIgnoreCaseAscii("HTTPS", "https"));
    CHECK(JsonUtil::startsWithIgnoreCaseAscii("HTTPS://example.com", "https://"));
    CHECK(JsonUtil::trimAscii(" \t\r\n hello world \n ") == "hello world");

    const auto parts = JsonUtil::splitAscii(" a , , b , c ", ',', true, true);
    REQUIRE(parts.size() == 3);
    CHECK(JsonUtil::joinStrings(parts, ":") == "a:b:c");
}

TEST_CASE("SettingsStore: versioned persistence, auto-mkdir, and advanced option sanitization")
{
    const auto defaultPath = SettingsStore::defaultPath();
    CHECK(defaultPath.filename() == "settings.json");
    CHECK(defaultPath.parent_path().filename() == "Whodis");
    CHECK(defaultPath.parent_path().parent_path().filename() == "Cyberbrand");

    WhodisTest::TempSettingsGuard guard;
    const auto nestedPath = guard.dir() / "nested" / "sub" / "settings.json";
    SettingsStore::setOverridePath(nestedPath);

    JsonUtil::Object adv;
    JsonUtil::set(adv, "protocol", JsonUtil::Value("auto"));
    JsonUtil::set(adv, "refresh_bootstrap", JsonUtil::Value(true));
    JsonUtil::set(adv, "enrichments", JsonUtil::makeStringArray({"otx"}));
    auto& netPol = JsonUtil::ensureObject(adv, "network_policy");
    JsonUtil::set(netPol, "allow_private", JsonUtil::Value(true));
    JsonUtil::set(netPol, "allow_insecure_http", JsonUtil::Value(true));
    auto& inv = JsonUtil::ensureObject(adv, "investigation");
    JsonUtil::set(inv, "related_limit", JsonUtil::Value(std::int64_t{30}));
    JsonUtil::set(inv, "enrichments", JsonUtil::makeStringArray({"otx", "rpki", "ct"}));

    SettingsStore writer;
    writer.setString("ui/theme", "dark");
    writer.setBool("ui/compact", true);
    writer.setInt64("ui/width", 1024);
    writer.setDouble("ui/split", 0.45);
    writer.setStringList("recent/targets", {"example.com", "1.1.1.1"});
    writer.setAdvancedOptions(JsonUtil::Value(adv));

    std::string flushError;
    REQUIRE(writer.flush(&flushError));
    CHECK(flushError.empty());
    CHECK(std::filesystem::exists(nestedPath));

    // Verify raw file has schema_version: 1 and stripped session-only keys.
    {
        std::ifstream input(nestedPath, std::ios::binary);
        const std::string raw((std::istreambuf_iterator<char>(input)),
                              std::istreambuf_iterator<char>());
        const auto diskRoot = JsonUtil::parseObject(raw);
        REQUIRE(diskRoot.has_value());
        CHECK(JsonUtil::getInt64(*diskRoot, "schema_version")
              == std::optional<std::int64_t>(SettingsStore::SchemaVersion));
        const auto* diskValues = JsonUtil::getObject(*diskRoot, "values");
        REQUIRE(diskValues != nullptr);
        const auto* diskAdv = JsonUtil::getObject(*diskValues, SettingsStore::AdvancedOptionsKey);
        REQUIRE(diskAdv != nullptr);
        CHECK(!JsonUtil::hasKey(*diskAdv, "network_policy"));
        CHECK(!JsonUtil::hasKey(*diskAdv, "enrichments"));
        CHECK(!JsonUtil::hasKey(*diskAdv, "refresh_bootstrap"));
        const auto* diskInv = JsonUtil::getObject(*diskAdv, "investigation");
        REQUIRE(diskInv != nullptr);
        CHECK(!JsonUtil::hasKey(*diskInv, "enrichments"));
        CHECK(JsonUtil::getInt64(*diskInv, "related_limit") == std::optional<std::int64_t>(30));
    }

    SettingsStore reader;
    CHECK(reader.getString("ui/theme") == std::optional<std::string>("dark"));
    CHECK(reader.getBool("ui/compact") == std::optional<bool>(true));
    CHECK(reader.getInt64("ui/width") == std::optional<std::int64_t>(1024));
    CHECK(reader.getDouble("ui/split") == std::optional<double>(0.45));
    const auto recent = reader.getStringList("recent/targets");
    REQUIRE(recent.size() == 2);
    CHECK(recent[0] == "example.com");
    CHECK(reader.remove("ui/compact"));
    CHECK(!reader.contains("ui/compact"));

    // Verify sanitization also runs on load if a file on disk contains session-only keys.
    {
        JsonUtil::Object tamperedValues;
        JsonUtil::set(tamperedValues, SettingsStore::AdvancedOptionsKey, JsonUtil::Value(adv));
        JsonUtil::Object tamperedRoot;
        JsonUtil::set(tamperedRoot, "schema_version", SettingsStore::SchemaVersion);
        JsonUtil::set(tamperedRoot, "values", JsonUtil::Value(std::move(tamperedValues)));

        std::ofstream output(nestedPath, std::ios::binary | std::ios::trunc);
        output << JsonUtil::toPrettyJson(JsonUtil::Value(std::move(tamperedRoot)), 2);
    }

    SettingsStore sanitizedReader;
    const auto loadedAdv = sanitizedReader.getAdvancedOptions();
    REQUIRE(loadedAdv.has_value());
    const auto* loadedAdvObj = JsonUtil::asObject(*loadedAdv);
    REQUIRE(loadedAdvObj != nullptr);
    CHECK(!JsonUtil::hasKey(*loadedAdvObj, "network_policy"));
    CHECK(!JsonUtil::hasKey(*loadedAdvObj, "enrichments"));
    CHECK(!JsonUtil::hasKey(*loadedAdvObj, "refresh_bootstrap"));
    const auto* loadedInv = JsonUtil::getObject(*loadedAdvObj, "investigation");
    REQUIRE(loadedInv != nullptr);
    CHECK(!JsonUtil::hasKey(*loadedInv, "enrichments"));
    CHECK(JsonUtil::getInt64(*loadedInv, "related_limit") == std::optional<std::int64_t>(30));
}

TEST_CASE("SettingsStore: corrupt reload preserves valid in-memory settings")
{
    WhodisTest::TempSettingsGuard guard;

    SettingsStore store;
    store.setString("ui/theme", "dark");
    store.setInt64("ui/width", 1280);
    REQUIRE(store.flush());

    auto writeRaw = [&](std::string_view contents) {
        std::ofstream output(guard.settingsPath(), std::ios::binary | std::ios::trunc);
        output << contents;
    };

    writeRaw("{corrupt json");
    CHECK(!store.reload());
    CHECK(store.getString("ui/theme") == std::optional<std::string>("dark"));
    CHECK(store.getInt64("ui/width") == std::optional<std::int64_t>(1280));

    writeRaw(R"({"schema_version": 999, "values": {"ui/theme": "light"}})");
    CHECK(!store.reload());
    CHECK(store.getString("ui/theme") == std::optional<std::string>("dark"));
    CHECK(store.getInt64("ui/width") == std::optional<std::int64_t>(1280));

    writeRaw(R"({"schema_version": 1, "values": ["not", "an", "object"]})");
    CHECK(!store.reload());
    CHECK(store.getString("ui/theme") == std::optional<std::string>("dark"));
    CHECK(store.getInt64("ui/width") == std::optional<std::int64_t>(1280));

    std::error_code ec;
    std::filesystem::remove(guard.settingsPath(), ec);
    CHECK(!store.reload());
    CHECK(store.getString("ui/theme") == std::optional<std::string>("dark"));
    CHECK(store.getInt64("ui/width") == std::optional<std::int64_t>(1280));
}

TEST_CASE("TestSupport: nested TempSettingsGuard saves and restores override path")
{
    SettingsStore::resetOverridePath();
    CHECK(!SettingsStore::overridePath().has_value());

    {
        WhodisTest::TempSettingsGuard outer;
        CHECK(SettingsStore::overridePath() == std::optional<std::filesystem::path>(outer.settingsPath()));
        CHECK(SettingsStore::activePath() == outer.settingsPath());

        {
            WhodisTest::TempSettingsGuard inner;
            CHECK(inner.settingsPath() != outer.settingsPath());
            CHECK(SettingsStore::overridePath()
                  == std::optional<std::filesystem::path>(inner.settingsPath()));
            CHECK(SettingsStore::activePath() == inner.settingsPath());
        }

        CHECK(SettingsStore::overridePath() == std::optional<std::filesystem::path>(outer.settingsPath()));
        CHECK(SettingsStore::activePath() == outer.settingsPath());
    }

    CHECK(!SettingsStore::overridePath().has_value());
    CHECK(SettingsStore::activePath() == SettingsStore::defaultPath());
}

TEST_CASE("ExternalLinks: URL validation and AppImage environment sanitization")
{
    ScopedExternalLinkHooks hooks;

    std::vector<std::string> launched;
    std::vector<std::string> failed;
    ExternalLinks::setLauncherHookForTesting([&](std::string_view url) {
        launched.emplace_back(url);
        return true;
    });
    ExternalLinks::setOpenFailureHandlerForTesting(
        [&](std::string_view url) { failed.emplace_back(url); });

    CHECK(ExternalLinks::open("https://example.com/path?a=1#frag"));
    CHECK(ExternalLinks::open("https://[2001:db8::1]/lookup"));
    REQUIRE(launched.size() == 2);
    CHECK(failed.empty());

    const std::array<std::string_view, 9> invalidUrls{
        "",
        "http://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user@example.com/path",
        "https://user:pass@example.com/path",
        "https://@example.com/path",
        "https://",
        "https://example.com/\nnewline",
    };
    for (const auto bad : invalidUrls) {
        CHECK(!ExternalLinks::open(bad));
    }
    CHECK(launched.size() == 2);
    CHECK(failed.size() == invalidUrls.size());

    // AppImage environment sanitization
    nuski::core::Process::Environment env{
        {"APPDIR", "/tmp/mount/whodis.AppDir"},
        {"APPIMAGE", "/opt/Whodis.AppImage"},
        {"ARGV0", "/opt/Whodis.AppImage"},
        {"PATH", "/tmp/mount/whodis.AppDir/usr/bin:/tmp/mount/whodis.AppDir/bin"},
        {"XDG_DATA_DIRS", "/tmp/mount/whodis.AppDir/usr/share/"},
        {"LD_LIBRARY_PATH", "/tmp/mount/whodis.AppDir/usr/lib:/tmp/mount/whodis.AppDir-extra/lib"},
        {"QT_PLUGIN_PATH", "/tmp/mount/whodis.AppDir/usr/plugins"},
        {"GTK_PATH", "/tmp/mount/whodis.AppDir/usr/lib/gtk:/usr/lib/gtk"},
        {"GDK_PIXBUF_MODULE_FILE", "/tmp/mount/whodis.AppDir/usr/lib/loaders.cache"},
        {"LD_PRELOAD", "/usr/lib/libcustom.so"},
        {"KEEP_ME", "preserved"},
    };

    const auto clean =
        ExternalLinks::sanitizedHostEnvironment(std::move(env), "/tmp/mount/whodis.AppDir/");

    REQUIRE(clean.contains("APPDIR"));
    CHECK(!clean.at("APPDIR").has_value());
    REQUIRE(clean.contains("APPIMAGE"));
    CHECK(!clean.at("APPIMAGE").has_value());
    REQUIRE(clean.contains("ARGV0"));
    CHECK(!clean.at("ARGV0").has_value());

    CHECK(clean.at("PATH")
          == std::optional<std::string>(
              "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"));
    CHECK(clean.at("XDG_DATA_DIRS")
          == std::optional<std::string>("/usr/local/share:/usr/share"));
    CHECK(clean.at("LD_LIBRARY_PATH")
          == std::optional<std::string>("/tmp/mount/whodis.AppDir-extra/lib"));
    CHECK(!clean.at("QT_PLUGIN_PATH").has_value());
    CHECK(clean.at("GTK_PATH") == std::optional<std::string>("/usr/lib/gtk"));
    CHECK(!clean.at("GDK_PIXBUF_MODULE_FILE").has_value());
    CHECK(clean.at("LD_PRELOAD") == std::optional<std::string>("/usr/lib/libcustom.so"));
    CHECK(clean.at("KEEP_ME") == std::optional<std::string>("preserved"));
}

TEST_CASE("ExternalLinks: revalidate mutable URLs before launching")
{
    ScopedExternalLinkHooks hooks;
    std::vector<std::string> launched;
    std::vector<std::string> failed;
    ExternalLinks::setLauncherHookForTesting([&](std::string_view text) {
        launched.emplace_back(text);
        return true;
    });
    ExternalLinks::setOpenFailureHandlerForTesting(
        [&](std::string_view text) { failed.emplace_back(text); });

    auto url = nuski::core::Url::parse("https://example.com/a%20b?q=1#frag");
    REQUIRE(url.has_value());
    CHECK(ExternalLinks::open(*url));
    REQUIRE(launched.size() == 1);
    CHECK(launched.front() == url->toString());

    constexpr std::array invalidHosts{"bad host", "bad\thost", "", "user@example.com"};
    for (const auto* host : invalidHosts) {
        url->host = host;
        const auto serialized = url->toString();
        CHECK(!ExternalLinks::canonicalHttpsUrl(serialized));
        CHECK(!ExternalLinks::open(*url));
        CHECK(!ExternalLinks::open(serialized));
    }
    CHECK(launched.size() == 1);
    CHECK(failed.size() == 2 * invalidHosts.size());
}

TEST_CASE("ExternalLinks: stderr omits credentials, query and fragment and escapes controls")
{
    ScopedExternalLinkHooks hooks;
    ExternalLinks::setLauncherHookForTesting([](std::string_view) { return false; });

    const auto url = nuski::core::Url::parse(
        "https://alice:password@example.com/path?token=secret#private");
    REQUIRE(url.has_value());
    std::string output;
    {
        ScopedCerrCapture capture;
        CHECK(!ExternalLinks::open(*url));
        CHECK(!ExternalLinks::open("https://example.com/@failed?token=secret#private"));
        CHECK(!ExternalLinks::open("https://alice:password@example.com/a\r\nb\x1b#private"));
        output = capture.text();
    }
    CHECK(output.find("https://example.com/path\n") != std::string::npos);
    CHECK(output.find("https://example.com/@failed\n") != std::string::npos);
    CHECK(output.find("https://example.com/a\\x0d\\x0ab\\x1b\n") != std::string::npos);
    CHECK(output.find("alice") == std::string::npos);
    CHECK(output.find("password") == std::string::npos);
    CHECK(output.find("secret") == std::string::npos);
    CHECK(output.find("private") == std::string::npos);
    CHECK(output.find_first_of("\r\x1b") == std::string::npos);
}

TEST_CASE("ExternalLinks: failure dialog lifecycle on OverlayStack")
{
    ScopedExternalLinkHooks hooks;
    ExternalLinks::setLauncherHookForTesting([](std::string_view) { return false; });

    const auto font = loadAnySystemFont();
    REQUIRE(font.has_value());

    nuski::HeadlessEventLoop loop;
    nuski::ui::UiContext ui(*font, nuski::themeTokens(), &loop);
    nuski::ui::OverlayStack overlays;

    CHECK(!ExternalLinks::open("https://example.com/manual-copy", {&overlays, &ui}));
    REQUIRE(overlays.top() != nullptr);
    CHECK(overlays.top()->semanticId == "externalLinks.openFailureDialog");

    auto* urlWidget = overlays.top()->find("externalLinks.openFailureUrl");
    auto* urlField = dynamic_cast<nuski::ui::LineEdit*>(urlWidget);
    REQUIRE(urlField != nullptr);
    CHECK(urlField->readOnly);
    CHECK(urlField->text() == "https://example.com/manual-copy");

    auto* copyButton = dynamic_cast<nuski::ui::Button*>(
        overlays.top()->find("externalLinks.copyUrlButton"));
    REQUIRE(copyButton != nullptr);
    copyButton->activate(ui);
    CHECK(ui.paste() == "https://example.com/manual-copy");

    auto* okButton = dynamic_cast<nuski::ui::Button*>(overlays.top()->find("externalLinks.okButton"));
    REQUIRE(okButton != nullptr);
    okButton->activate(ui);
    CHECK(overlays.top() == nullptr);
    ui.flushDeferred();

    // Verify real Escape-key dismissal via dispatched KeyEvent.
    CHECK(!ExternalLinks::open("http://blocked.example/insecure", {&overlays, &ui}));
    REQUIRE(overlays.top() != nullptr);
    overlays.arrange({0.0f, 0.0f, 800.0f, 600.0f});
    nuski::window::KeyEvent escapePress;
    escapePress.key = nuski::window::Key::Escape;
    escapePress.pressed = true;
    ui.dispatch(overlays, nuski::window::InputEvent{escapePress});
    CHECK(overlays.top() == nullptr);
    ui.flushDeferred();
}

TEST_CASE("ExternalLinks: default host fallback, stderr diagnostic, and OverlayStack teardown")
{
    ScopedExternalLinkHooks hooks;
    ExternalLinks::setLauncherHookForTesting([](std::string_view) { return false; });

    // No host context and no failure handler writes a clear stderr diagnostic.
    {
        ScopedCerrCapture capture;
        CHECK(!ExternalLinks::open("https://example.com/no-ui-host"));
        const std::string output = capture.text();
        CHECK(!output.empty());
        CHECK(output.find("https://example.com/no-ui-host") != std::string::npos);
    }

    const auto font = loadAnySystemFont();
    REQUIRE(font.has_value());

    nuski::HeadlessEventLoop loop;
    nuski::ui::UiContext ui(*font, nuski::themeTokens(), &loop);
    auto overlays = std::make_unique<nuski::ui::OverlayStack>();

    // Default host context is used when open() is called with an empty HostContext.
    ExternalLinks::setDefaultHostContext({overlays.get(), &ui});
    CHECK(!ExternalLinks::open("https://example.com/default-host"));
    REQUIRE(overlays->top() != nullptr);
    CHECK(overlays->top()->semanticId == "externalLinks.openFailureDialog");

    auto* urlField = dynamic_cast<nuski::ui::LineEdit*>(
        overlays->top()->find("externalLinks.openFailureUrl"));
    REQUIRE(urlField != nullptr);
    CHECK(urlField->text() == "https://example.com/default-host");

    // Destroying the parent OverlayStack cleans up the failure dialog safely.
    const nuski::WeakRef<nuski::ui::Widget> dialogRef(*overlays->top());
    CHECK(dialogRef.alive());
    overlays.reset();
    ui.flushDeferred();
    CHECK(!dialogRef.alive());

    // After default OverlayStack destruction, open() degrades safely to stderr diagnostic.
    {
        ScopedCerrCapture capture;
        CHECK(!ExternalLinks::open("https://example.com/after-teardown"));
        const std::string output = capture.text();
        CHECK(output.find("https://example.com/after-teardown") != std::string::npos);
    }
}

TEST_CASE("TestSupport: waitUntil drives EventLoop until predicate becomes true")
{
    nuski::EventLoop loop;
    bool fired = false;
    loop.addTimer(10, false, [&] { fired = true; });
    CHECK(WhodisTest::waitUntil(loop, [&] { return fired; }, 500));
    CHECK(fired);
}

WHODIS_TEST_MAIN()
