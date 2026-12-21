#include "MainWindow.h"
#include "Appearance.h"

#include <iostream>

#include <nuski/agent/agent_bridge.h>
#include <nuski/core/cli.h>

#ifdef _WIN32
#include <cstdio>
#include <windows.h>
#endif

namespace {
void attachConsole()
{
#ifdef _WIN32
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        auto redirect = [](DWORD handle, std::FILE* stream) {
            const auto type = GetFileType(GetStdHandle(handle));
            if (type != FILE_TYPE_UNKNOWN && type != FILE_TYPE_CHAR)
                return;
#ifdef _MSC_VER
            std::FILE* output = nullptr;
            freopen_s(&output, "CONOUT$", "w", stream);
#else
            std::freopen("CONOUT$", "w", stream);
#endif
        };
        redirect(STD_OUTPUT_HANDLE, stdout);
        redirect(STD_ERROR_HANDLE, stderr);
    }
#endif
}

int audit()
{
    nuski::HeadlessEventLoop loop;
    WindowSession::Config config;
    config.width = 900;
    config.height = 640;
    bool passed = true;
    JsonUtil::Object summary;
    for (bool dark : {false, true}) {
        auto session = WindowSession::createHeadless(loop, config);
        auto& ctx = session->context();
        ctx.theme = Appearance::toThemeTokens(Appearance::themedPalette(Appearance::defaultLightPalette(), dark));
        session->root().emplace<MainWindow>(loop, true, false);
        nuski::agent::AgentBridge bridge(session->root(), ctx, config.width, config.height);
        const bool rendered = bridge.settle() && bridge.hasCoherentPixels();
        auto report = bridge.auditPassive();
        if (!rendered || report.incomplete || !report.passed || !report.violations.empty())
            passed = false;
        summary[dark ? "dark" : "light"] = report.toJson();
    }
    summary["passed"] = passed;
    std::cout << JsonUtil::toCompactJson(summary) << '\n';
    return passed ? 0 : 1;
}
} // namespace

int main(int argc, char** argv)
{
    if (argc > 1)
        attachConsole();
    nuski::CliParser parser;
    parser.addFlag("headless-audit");
    const auto args = parser.parse(argc, argv);
    if (!args || !args.positionals.empty()) {
        std::cerr << (args.error.empty() ? "Unexpected positional argument" : args.error) << '\n';
        return 1;
    }
    if (args.helpRequested()) {
        std::cout << "Usage: whodis-gui [--headless-audit | --version | --help]\n"
                     "  --headless-audit  Audit the light and dark interfaces without opening a window\n"
                     "  --version         Print the application version\n"
                     "  --help            Show this help\n";
        return 0;
    }
    if (args.versionRequested()) {
        std::cout << "whodis-gui " WHODIS_GUI_VERSION "\n";
        return 0;
    }
    try {
        if (args.has("headless-audit"))
            return audit();
        nuski::EventLoop loop;
        MainWindowHost host(loop);
        loop.run();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "whodis-gui: " << error.what() << '\n';
        return 1;
    }
}
