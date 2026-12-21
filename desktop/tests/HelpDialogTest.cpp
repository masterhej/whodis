#include "HelpDialog.h"
#include "JsonUtil.h"
#include "TestSupport.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nuski/agent/agent_bridge.h>

using namespace nuski::ui;
using namespace nuski::window;

namespace {

struct Scene {
    nuski::HeadlessEventLoop loop;
    std::unique_ptr<WindowSession> session = WindowSession::createHeadless(loop);
    OverlayStack& root = session->root();
    UiContext& ctx = session->context();
    nuski::gfx::DrawList frame;

    void draw(float width = 860, float height = 620, float scale = 1)
    {
        frame.clear();
        ctx.RenderFrame(root, frame, width, height, scale);
    }

    void click(float x, float y)
    {
        ctx.dispatch(root, PointerButtonEvent{x, y, MouseButton::Left, true});
        ctx.dispatch(root, PointerButtonEvent{x, y, MouseButton::Left, false});
    }
};

struct ScopedExternalLinkHooks {
    ~ScopedExternalLinkHooks()
    {
        ExternalLinks::setLauncherHookForTesting({});
        ExternalLinks::setOpenFailureHandlerForTesting({});
    }
};

DataGridView* topicsGrid(HelpDialog& help)
{
    return dynamic_cast<DataGridView*>(help.find("helpTopics"));
}

std::size_t spanIndex(const std::vector<TextSpan>& spans, std::string_view text)
{
    for (std::size_t index = 0; index < spans.size(); ++index) {
        if (spans[index].text == text)
            return index;
    }
    return std::string::npos;
}

std::string joinedSpans(const std::vector<TextSpan>& spans)
{
    std::string text;
    for (const auto& span : spans)
        text.append(span.text);
    return text;
}

void checkStoredGeometry(std::int64_t width, std::int64_t height)
{
    SettingsStore stored;
    const auto geometry = stored.getValue("help/geometry");
    REQUIRE(geometry.has_value());
    const auto* values = JsonUtil::asArray(*geometry);
    REQUIRE(values != nullptr);
    REQUIRE(values->size() == 2);
    CHECK(JsonUtil::asInt64((*values)[0]) == std::optional<std::int64_t>(width));
    CHECK(JsonUtil::asInt64((*values)[1]) == std::optional<std::int64_t>(height));
}

void clickSpan(Scene& scene, RichText& rich, std::size_t index)
{
    const auto box = rich.spanBounds(index);
    scene.click(box.x + box.width / 2, box.y + box.height / 2);
}

} // namespace

TEST_CASE("HelpDialog loads all bundled topics and exposes the required controls")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& help = scene.root.emplace<HelpDialog>();

    REQUIRE(help.topicCount() == 9);
    CHECK(help.currentTitle() == "Getting started");
    CHECK(help.currentTopicId() == "overview");
    CHECK(help.contentPlainText().find("Whodis accepts a domain") != std::string::npos);

    scene.draw();
    auto* search = dynamic_cast<LineEdit*>(help.find("helpSearch"));
    REQUIRE(search != nullptr);
    CHECK(search->placeholder == "Search help topics");
    CHECK(search->clearable);
    CHECK(search->accessibleName == "Search Whodis help");

    auto* topics = topicsGrid(help);
    REQUIRE(topics != nullptr);
    CHECK(topics->accessibleName == "Help topics");
    CHECK(topics->rowCount() == 9);
    REQUIRE(topics->rowCount() > 0);
    CHECK(topics->row(0).cells[0].text == "Getting started");
    CHECK(topics->row(0).cells[0].tooltip
          == "Choose the smallest operation that answers your question.");
    REQUIRE(!topics->columns().empty());
    CHECK(topics->columns()[0].width <= 260);
    CHECK(topics->maximumX() == 0);

    auto* splitter = dynamic_cast<Splitter*>(help.find("helpSplitter"));
    REQUIRE(splitter != nullptr);
    CHECK(std::abs(splitter->ratio() - 220.f / 860.f) < 0.001f);

    auto* content = dynamic_cast<RichText*>(help.find("helpContent"));
    REQUIRE(content != nullptr);
    CHECK(content->accessibleName == "Help topic content");
    CHECK(content->lineCount() > 5);
    CHECK(dynamic_cast<Button*>(help.find("helpClose")) != nullptr);
}

TEST_CASE("Ctrl+F focuses search and the close button emits closeRequested")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& help = scene.root.emplace<HelpDialog>();
    scene.draw();

    KeyEvent findKey;
    findKey.key = Key::F;
    findKey.pressed = true;
    findKey.mods = ModCtrl;
    scene.ctx.dispatch(scene.root, InputEvent{findKey});
    CHECK(scene.ctx.focused() == help.find("helpSearch"));

    bool requested = false;
    help.keep(help.closeRequested.connect([&] { requested = true; }));
    auto* close = dynamic_cast<Button*>(help.find("helpClose"));
    REQUIRE(close != nullptr);
    close->activate(scene.ctx);
    CHECK(requested);
}

TEST_CASE("HelpDialog filters case-insensitively, shows the smart-quote empty message, and restores rows")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& help = scene.root.emplace<HelpDialog>();
    auto* topics = topicsGrid(help);
    REQUIRE(topics != nullptr);

    help.setSearchText("TeLeMeTrY");
    CHECK(topics->rowCount() == 1);
    CHECK(help.currentTitle() == "Privacy and network safety");
    CHECK(help.currentTopicId() == "privacy");
    CHECK(help.contentPlainText().find("telemetry") != std::string::npos);

    help.setSearchText("no-such-help-topic");
    CHECK(topics->rowCount() == 0);
    CHECK(help.contentPlainText() == "No help topics match “no-such-help-topic”.");

    help.setSearchText("");
    CHECK(topics->rowCount() == 9);
    CHECK(help.currentTopicId() == "privacy");
    CHECK(help.currentTitle() == "Privacy and network safety");
}

TEST_CASE("HelpDialog persists and restores its topic and geometry")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& help = scene.root.emplace<HelpDialog>();
    scene.draw(760, 500);
    help.setSearchText("telemetry");
    help.saveState();

    SettingsStore stored;
    CHECK(stored.getString("help/topic") == std::optional<std::string>("privacy"));
    const auto geometry = stored.getValue("help/geometry");
    REQUIRE(geometry.has_value());
    const auto* values = JsonUtil::asArray(*geometry);
    REQUIRE(values != nullptr);
    REQUIRE(values->size() == 2);
    CHECK(JsonUtil::asInt64((*values)[0]) == std::optional<std::int64_t>(760));
    CHECK(JsonUtil::asInt64((*values)[1]) == std::optional<std::int64_t>(500));

    HelpDialog restored;
    CHECK(restored.currentTopicId() == "privacy");
    CHECK(restored.currentTitle() == "Privacy and network safety");
}

TEST_CASE("HelpWindow hosts a modeless session and saves state when closed")
{
    WhodisTest::TempSettingsGuard guard;
    nuski::HeadlessEventLoop loop;
    HelpWindow host;
    REQUIRE(host.openHeadlessWindow(loop));
    REQUIRE(host.dialog() != nullptr);
    REQUIRE(host.session() != nullptr);
    CHECK(host.isOpen());
    CHECK(host.session()->window().logicalWidth() == HelpWindow::defaultWidth);
    CHECK(host.session()->window().logicalHeight() == HelpWindow::defaultHeight);

    host.dialog()->setSearchText("telemetry");
    host.closeWindow();
    loop.runOnce(0);

    SettingsStore stored;
    CHECK(stored.getString("help/topic") == std::optional<std::string>("privacy"));
    const auto geometry = stored.getValue("help/geometry");
    REQUIRE(geometry.has_value());
    const auto* values = JsonUtil::asArray(*geometry);
    REQUIRE(values != nullptr);
    REQUIRE(values->size() == 2);
    CHECK(JsonUtil::asInt64((*values)[0]) == std::optional<std::int64_t>(860));
    CHECK(JsonUtil::asInt64((*values)[1]) == std::optional<std::int64_t>(620));
}

TEST_CASE("HelpWindow handles CloseEvent and close button while preserving geometry across reopen")
{
    WhodisTest::TempSettingsGuard guard;
    nuski::HeadlessEventLoop loop;
    HelpWindow host;
    REQUIRE(host.openHeadlessWindow(loop));
    auto* firstSession = host.session();
    REQUIRE(firstSession != nullptr);
    CHECK(host.openHeadlessWindow(loop));
    CHECK(host.session() == firstSession);

    host.session()->window().injectEvent(ResizeEvent{760, 500, 760, 500, 1});
    host.dialog()->setSearchText("telemetry");
    host.session()->window().injectEvent(CloseEvent{});
    loop.run();
    CHECK(!host.isOpen());
    {
        SettingsStore stored;
        CHECK(stored.getString("help/topic") == std::optional<std::string>("privacy"));
    }
    checkStoredGeometry(760, 500);

    REQUIRE(host.openHeadlessWindow(loop));
    CHECK(host.isOpen());
    CHECK(host.session()->window().logicalWidth() == 760);
    CHECK(host.session()->window().logicalHeight() == 500);
    REQUIRE(host.dialog() != nullptr);
    CHECK(host.dialog()->currentTopicId() == "privacy");

    auto* close = dynamic_cast<Button*>(host.dialog()->find("helpClose"));
    REQUIRE(close != nullptr);
    close->activate(host.session()->context());
    loop.run();
    CHECK(!host.isOpen());
    {
        SettingsStore stored;
        CHECK(stored.getString("help/topic") == std::optional<std::string>("privacy"));
    }
    checkStoredGeometry(760, 500);
}

TEST_CASE("Markdown conversion renders headings, emphasis, code, bullets, and fenced blocks")
{
    const auto spans = HelpDialog::markdownToTextSpans(
        "# Title\n\nA paragraph with **bold text** and `inline code`.\n\n"
        "- first\n* second **strong**\n\n```text\nfenced <code>\nsecond line\n```\n");
    const std::string plain = joinedSpans(spans);

    CHECK(plain.find("Title") != std::string::npos);
    CHECK(plain.find("bold text") != std::string::npos);
    CHECK(plain.find("inline code") != std::string::npos);
    CHECK(plain.find("• first") != std::string::npos);
    CHECK(plain.find("• second strong") != std::string::npos);
    CHECK(plain.find("fenced <code>\nsecond line") != std::string::npos);
    CHECK(plain.find("**") == std::string::npos);
    CHECK(plain.find("```") == std::string::npos);

    CHECK(std::any_of(spans.begin(), spans.end(), [](const TextSpan& span) {
        return span.text == "Title" && span.bold;
    }));
    CHECK(std::any_of(spans.begin(), spans.end(), [](const TextSpan& span) {
        return span.text == "bold text" && span.bold;
    }));
    CHECK(std::any_of(spans.begin(), spans.end(), [](const TextSpan& span) {
        return span.text == "inline code" && span.code;
    }));
    CHECK(std::any_of(spans.begin(), spans.end(), [](const TextSpan& span) {
        return span.text == "fenced <code>" && span.code;
    }));
}

TEST_CASE("Clicking an HTTPS markdown link opens it while a non-HTTPS link is inert")
{
    ScopedExternalLinkHooks hooks;
    std::vector<std::string> launched;
    ExternalLinks::setLauncherHookForTesting([&](std::string_view url) {
        launched.emplace_back(url);
        return true;
    });

    auto spans = HelpDialog::markdownToTextSpans(
        "[secure](https://example.com/docs) then [insecure](http://example.com/docs)");
    const std::size_t secure = spanIndex(spans, "secure");
    const std::size_t insecure = spanIndex(spans, "insecure");
    REQUIRE(secure != std::string::npos);
    REQUIRE(insecure != std::string::npos);
    REQUIRE(spans[secure].onClick);
    CHECK(!spans[insecure].onClick);

    Scene scene;
    auto& rich = scene.root.emplace<RichText>(std::move(spans));
    scene.draw(500, 160);
    clickSpan(scene, rich, insecure);
    CHECK(launched.empty());
    clickSpan(scene, rich, secure);
    REQUIRE(launched.size() == 1);
    CHECK(launched.front() == "https://example.com/docs");
}

TEST_CASE("Populated HelpDialog passes AgentBridge passive audit")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    scene.root.emplace<HelpDialog>();
    nuski::agent::AgentBridge bridge(scene.root, scene.ctx, 860, 620);
    REQUIRE(bridge.settle());
    REQUIRE(bridge.hasCoherentPixels());
    const auto report = bridge.auditPassive();
    for (const auto& violation : report.violations) {
        std::cerr << violation.semanticId << " " << violation.audit << " " << violation.message
                  << '\n';
    }
    CHECK(!report.incomplete);
    CHECK(report.passed);
    CHECK(report.violations.empty());
}

WHODIS_TEST_MAIN()
