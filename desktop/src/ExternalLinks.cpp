#include "ExternalLinks.h"

#include "JsonUtil.h"

#include <array>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <system_error>
#include <utility>
#include <vector>

#include <nuski/core/fs.h>
#include <nuski/core/weak_ref.h>
#include <nuski/ui/controls.h>
#include <nuski/ui/layout.h>
#include <nuski/ui/overlays.h>
#include <nuski/ui/text_controls.h>
#include <nuski/ui/ui_context.h>

#if defined(__linux__)
#include <unistd.h>
extern char** environ;
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

constexpr std::string_view kFallbackPath =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
constexpr std::string_view kFallbackXdgDataDirs = "/usr/local/share:/usr/share";

struct HookState {
    std::mutex mutex;
    ExternalLinks::LauncherHook launcher;
    ExternalLinks::OpenFailureHandler failureHandler;
    nuski::WeakRef<nuski::ui::OverlayStack> defaultOverlays;
    nuski::WeakRef<nuski::ui::UiContext> defaultUi;
};

HookState& hookState()
{
    static HookState state;
    return state;
}

ExternalLinks::LauncherHook currentLauncherHook()
{
    auto& state = hookState();
    std::lock_guard lock(state.mutex);
    return state.launcher;
}

ExternalLinks::OpenFailureHandler currentFailureHandler()
{
    auto& state = hookState();
    std::lock_guard lock(state.mutex);
    return state.failureHandler;
}

std::string cleanPosixPath(std::string_view raw)
{
    std::string cleaned = std::filesystem::path(raw).lexically_normal().generic_string();
    while (cleaned.size() > 1) {
        if (cleaned.ends_with("/.")) {
            cleaned.erase(cleaned.size() - 2);
            if (cleaned.empty()) {
                return "/";
            }
            continue;
        }
        if (cleaned.back() == '/') {
            cleaned.pop_back();
            continue;
        }
        break;
    }
    return cleaned;
}

bool isInsideAppDir(std::string_view path, std::string_view appDir)
{
    if (path.empty() || appDir.empty()) {
        return false;
    }
    const std::string cleanPath = cleanPosixPath(path);
    const std::string cleanAppDir = cleanPosixPath(appDir);
    if (cleanPath == cleanAppDir) {
        return true;
    }
    if (cleanAppDir == "/") {
        return cleanPath.starts_with('/');
    }
    return cleanPath.size() > cleanAppDir.size()
        && cleanPath.starts_with(cleanAppDir)
        && cleanPath[cleanAppDir.size()] == '/';
}

void stripAppDirEntries(nuski::core::Process::Environment& environment,
                        std::string_view name,
                        std::string_view appDir,
                        std::string_view fallback = {})
{
    const std::string key(name);
    std::vector<std::string> retained;
    if (const auto it = environment.find(key); it != environment.end() && it->second.has_value()) {
        for (const auto& entry : JsonUtil::splitAscii(*it->second, ':', true, false)) {
            if (!isInsideAppDir(entry, appDir)) {
                retained.push_back(entry);
            }
        }
    }

    if (retained.empty()) {
        if (fallback.empty()) {
            environment[key] = std::nullopt;
        } else {
            environment[key] = std::string(fallback);
        }
        return;
    }
    environment[key] = JsonUtil::joinStrings(retained, ":");
}

bool hasWhitespaceOrControl(std::string_view text) noexcept
{
    for (unsigned char byte : text) {
        if (byte <= 0x20u || byte == 0x7fu) {
            return true;
        }
    }
    return false;
}

std::string diagnosticUrl(std::string_view text)
{
    text = text.substr(0, text.find_first_of("?#"));
    std::string result;
    // Strip credentials even when a malformed URL cannot be parsed by Nuski.
    constexpr std::string_view https = "https://";
    auto authority = text;
    if (JsonUtil::startsWithIgnoreCaseAscii(text, https)) {
        result = https;
        text.remove_prefix(https.size());
        authority = text.substr(0, text.find('/'));
    }
    if (const auto at = authority.rfind('@'); at != std::string_view::npos) {
        text.remove_prefix(at + 1);
    }

    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char byte : text) {
        if (byte < 0x20u || byte == 0x7fu) {
            result += "\\x";
            result += hex[byte >> 4];
            result += hex[byte & 0xf];
        } else {
            result += static_cast<char>(byte);
        }
    }
    return result;
}

#if defined(__linux__)
std::string envValue(const char* name)
{
    const char* raw = std::getenv(name);
    return raw ? std::string(raw) : std::string();
}

nuski::core::Process::Environment currentProcessEnvironment()
{
    nuski::core::Process::Environment env;
    if (!environ) {
        return env;
    }
    for (char** cursor = environ; *cursor != nullptr; ++cursor) {
        const std::string_view entry(*cursor);
        const std::size_t eq = entry.find('=');
        if (eq == std::string_view::npos || eq == 0) {
            continue;
        }
        env.emplace(std::string(entry.substr(0, eq)), std::string(entry.substr(eq + 1)));
    }
    return env;
}

bool isExecutableRegularFile(const std::filesystem::path& path)
{
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec) && !ec
        && ::access(path.c_str(), X_OK) == 0;
}

bool isLinuxAppImageSession()
{
    return !envValue("APPDIR").empty() || !envValue("APPIMAGE").empty();
}

bool startLinuxAppImageHostBrowser(const std::string& canonicalUrl)
{
    const std::string appDir = envValue("APPDIR");

    struct Opener {
        const char* program;
        const char* extraArg;
    };
    constexpr std::array<Opener, 5> kOpeners{{
        {"/usr/bin/xdg-open", nullptr},
        {"/usr/local/bin/xdg-open", nullptr},
        {"/bin/xdg-open", nullptr},
        {"/usr/bin/gio", "open"},
        {"/usr/local/bin/gio", "open"},
    }};

    const auto env = ExternalLinks::sanitizedHostEnvironment(currentProcessEnvironment(), appDir);
    for (const auto& opener : kOpeners) {
        const std::filesystem::path executable(opener.program);
        if (!isExecutableRegularFile(executable)) {
            continue;
        }
        nuski::core::Process::Arguments args;
        if (opener.extraArg != nullptr) {
            args.emplace_back(opener.extraArg);
        }
        args.push_back(canonicalUrl);
        if (nuski::core::Process::spawnDetached(executable, args, env)) {
            return true;
        }
    }
    return false;
}
#endif

bool launchPlatformBrowser(const std::string& canonicalUrl)
{
#if defined(__linux__)
    if (isLinuxAppImageSession()) {
        return startLinuxAppImageHostBrowser(canonicalUrl);
    }
    const auto xdgOpen = nuski::core::StandardPaths::findExecutable("xdg-open");
    if (!xdgOpen.has_value()) {
        return false;
    }
    return nuski::core::Process::spawnDetached(*xdgOpen, {canonicalUrl});
#elif defined(__APPLE__)
    return nuski::core::Process::spawnDetached("/usr/bin/open", {canonicalUrl});
#elif defined(_WIN32)
    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, canonicalUrl.data(),
        static_cast<int>(canonicalUrl.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    std::wstring wideUrl(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, canonicalUrl.data(),
                            static_cast<int>(canonicalUrl.size()), wideUrl.data(), needed)
        <= 0) {
        return false;
    }
    const auto result = reinterpret_cast<std::intptr_t>(
        ShellExecuteW(nullptr, L"open", wideUrl.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
    return result > 32;
#else
    (void)canonicalUrl;
    return false;
#endif
}

class OpenFailureDialog final : public nuski::ui::ModalDialog {
public:
    explicit OpenFailureDialog(std::string title)
        : ModalDialog(std::move(title))
    {
    }

    void onDismiss(nuski::ui::UiContext& ctx) override
    {
        dismissing_ = true;
        ModalDialog::onDismiss(ctx);
        dismissing_ = false;
    }

    [[nodiscard]] bool isDismissing() const noexcept { return dismissing_; }

private:
    bool dismissing_ = false;
};

void pushOpenFailureDialog(std::string_view urlText,
                           nuski::ui::OverlayStack& overlays,
                           nuski::ui::UiContext& ui)
{
    auto dialog = std::make_unique<OpenFailureDialog>("Could not open link");
    dialog->semanticId = "externalLinks.openFailureDialog";
    dialog->accessibleName = "Could not open link";
    dialog->preferred = {460.0f, 0.0f};

    auto& message = dialog->body.emplace<nuski::ui::Label>(
        "Whodis could not start the default web browser. Copy this address and open it manually:");
    message.wordWrap = true;
    message.semanticId = "externalLinks.openFailureMessage";

    const std::string plainUrl(urlText);
    auto& urlField = dialog->body.emplace<nuski::ui::LineEdit>(plainUrl);
    urlField.readOnly = true;
    urlField.semanticId = "externalLinks.openFailureUrl";
    urlField.accessibleName = "Link address";
    urlField.select(0, urlField.text().size());

    auto& copyButton = dialog->buttonBar.emplace<nuski::ui::Button>(
        "Copy Address", nuski::ui::ButtonVariant::Tonal);
    copyButton.semanticId = "externalLinks.copyUrlButton";

    auto& okButton = dialog->buttonBar.emplace<nuski::ui::Button>(
        "OK", nuski::ui::ButtonVariant::Primary);
    okButton.semanticId = "externalLinks.okButton";

    const nuski::WeakRef<OpenFailureDialog> dialogRef(*dialog);
    const nuski::WeakRef<nuski::ui::OverlayStack> overlaysRef(overlays);
    const nuski::WeakRef<nuski::ui::UiContext> uiRef(ui);

    urlField.keep(urlField.escapePressed.connect([dialogRef] {
        dialogRef.invoke([](OpenFailureDialog& dlg) { dlg.reject(); });
    }));
    copyButton.keep(copyButton.clicked.connect([uiRef, plainUrl] {
        uiRef.invoke([&](nuski::ui::UiContext& ctx) { ctx.copy(plainUrl); });
    }));
    okButton.keep(okButton.clicked.connect([dialogRef] {
        dialogRef.invoke([](OpenFailureDialog& dlg) { dlg.accept(); });
    }));
    dialog->keep(dialog->finished.connect([dialogRef, overlaysRef, uiRef](bool) {
        dialogRef.invoke([&](OpenFailureDialog& dlg) {
            if (dlg.isDismissing()) {
                return;
            }
            overlaysRef.invoke([&](nuski::ui::OverlayStack& activeOverlays) {
                uiRef.invoke([&](nuski::ui::UiContext& ctx) {
                    if (activeOverlays.top() == &dlg) {
                        activeOverlays.close(ctx);
                    }
                });
            });
        });
    }));

    overlays.push(std::move(dialog), ui);
}

bool showOnHost(std::string_view urlText, ExternalLinks::HostContext host)
{
    if (host.overlays && host.ui) {
        pushOpenFailureDialog(urlText, *host.overlays, *host.ui);
        return true;
    }

    nuski::WeakRef<nuski::ui::OverlayStack> overlaysRef;
    nuski::WeakRef<nuski::ui::UiContext> uiRef;
    {
        auto& state = hookState();
        std::lock_guard lock(state.mutex);
        overlaysRef = state.defaultOverlays;
        uiRef = state.defaultUi;
    }

    bool shown = false;
    overlaysRef.invoke([&](nuski::ui::OverlayStack& overlays) {
        uiRef.invoke([&](nuski::ui::UiContext& ui) {
            pushOpenFailureDialog(urlText, overlays, ui);
            shown = true;
        });
    });
    return shown;
}

void notifyOpenFailure(std::string_view urlText, ExternalLinks::HostContext host)
{
    if (auto handler = currentFailureHandler()) {
        handler(urlText);
        return;
    }
    ExternalLinks::showOpenFailureDialog(urlText, host);
}

bool launchCanonicalUrl(const std::string& canonicalUrl)
{
    if (auto hook = currentLauncherHook()) {
        return hook(canonicalUrl);
    }
    return launchPlatformBrowser(canonicalUrl);
}

} // namespace

namespace ExternalLinks {

bool isValidHttpsUrl(const nuski::core::Url& url) noexcept
{
    return url.hasAuthority
        && JsonUtil::equalsIgnoreCaseAscii(url.scheme, "https")
        && !url.host.empty()
        && !hasWhitespaceOrControl(url.host)
        && !url.userinfo.has_value();
}

std::optional<std::string> canonicalHttpsUrl(std::string_view rawUrl)
{
    if (rawUrl.empty() || hasWhitespaceOrControl(rawUrl)) {
        return std::nullopt;
    }
    const auto parsed = nuski::core::Url::parse(rawUrl);
    if (!parsed.has_value() || !isValidHttpsUrl(*parsed)) {
        return std::nullopt;
    }
    return parsed->toString();
}

nuski::core::Process::Environment sanitizedHostEnvironment(
    nuski::core::Process::Environment environment,
    std::string_view appDir)
{
    for (const std::string_view name : {"APPDIR", "APPIMAGE", "ARGV0"}) {
        environment[std::string(name)] = std::nullopt;
    }

    stripAppDirEntries(environment, "PATH", appDir, kFallbackPath);
    stripAppDirEntries(environment, "LD_LIBRARY_PATH", appDir);
    stripAppDirEntries(environment, "XDG_DATA_DIRS", appDir, kFallbackXdgDataDirs);

    constexpr std::array<std::string_view, 8> kStrippedPathVars{
        "QT_PLUGIN_PATH",
        "QT_QPA_PLATFORM_PLUGIN_PATH",
        "QML2_IMPORT_PATH",
        "QML_IMPORT_PATH",
        "GIO_EXTRA_MODULES",
        "GI_TYPELIB_PATH",
        "GTK_PATH",
        "GDK_PIXBUF_MODULEDIR",
    };
    for (const std::string_view name : kStrippedPathVars) {
        stripAppDirEntries(environment, name, appDir);
    }

    for (const std::string_view name : {"GDK_PIXBUF_MODULE_FILE", "LD_PRELOAD"}) {
        const std::string key(name);
        const auto it = environment.find(key);
        if (it != environment.end() && it->second.has_value()
            && isInsideAppDir(*it->second, appDir)) {
            it->second = std::nullopt;
        }
    }

    return environment;
}

void setDefaultHostContext(HostContext host)
{
    auto& state = hookState();
    std::lock_guard lock(state.mutex);
    if (host.overlays && host.ui) {
        state.defaultOverlays = nuski::WeakRef<nuski::ui::OverlayStack>(*host.overlays);
        state.defaultUi = nuski::WeakRef<nuski::ui::UiContext>(*host.ui);
    } else {
        state.defaultOverlays = {};
        state.defaultUi = {};
    }
}

void setLauncherHookForTesting(LauncherHook hook)
{
    auto& state = hookState();
    std::lock_guard lock(state.mutex);
    state.launcher = std::move(hook);
}

void setOpenFailureHandlerForTesting(OpenFailureHandler handler)
{
    auto& state = hookState();
    std::lock_guard lock(state.mutex);
    state.failureHandler = std::move(handler);
}

void showOpenFailureDialog(std::string_view urlText, HostContext host)
{
    if (!showOnHost(urlText, host)) {
        std::cerr << "ExternalLinks: could not open link (no active UI host): "
                  << diagnosticUrl(urlText) << '\n';
    }
}

bool open(const nuski::core::Url& url, HostContext host)
{
    const std::string serialized = url.toString();
    if (!isValidHttpsUrl(url)) {
        notifyOpenFailure(serialized, host);
        return false;
    }
    return open(serialized, host);
}

bool open(std::string_view rawUrl, HostContext host)
{
    const auto canonical = canonicalHttpsUrl(rawUrl);
    if (canonical.has_value() && launchCanonicalUrl(*canonical)) {
        return true;
    }
    notifyOpenFailure(canonical.value_or(std::string(rawUrl)), host);
    return false;
}

} // namespace ExternalLinks
