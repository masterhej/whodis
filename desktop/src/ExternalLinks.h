#pragma once

#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <nuski/core/process.h>
#include <nuski/core/url.h>

namespace nuski::ui {
class OverlayStack;
class UiContext;
} // namespace nuski::ui

namespace ExternalLinks {

struct HostContext {
    nuski::ui::OverlayStack* overlays = nullptr;
    nuski::ui::UiContext* ui = nullptr;
};

using LauncherHook = std::function<bool(std::string_view canonicalUrl)>;
using OpenFailureHandler = std::function<void(std::string_view urlText)>;

[[nodiscard]] bool isValidHttpsUrl(const nuski::core::Url& url) noexcept;
[[nodiscard]] std::optional<std::string> canonicalHttpsUrl(std::string_view rawUrl);

[[nodiscard]] nuski::core::Process::Environment sanitizedHostEnvironment(
    nuski::core::Process::Environment environment,
    std::string_view appDir);

void setDefaultHostContext(HostContext host);
void setLauncherHookForTesting(LauncherHook hook);
void setOpenFailureHandlerForTesting(OpenFailureHandler handler);

void showOpenFailureDialog(std::string_view urlText, HostContext host);

bool open(const nuski::core::Url& url, HostContext host = {});
bool open(std::string_view rawUrl, HostContext host = {});

} // namespace ExternalLinks
