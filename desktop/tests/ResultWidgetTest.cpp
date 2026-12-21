#include "Appearance.h"
#include "MainWindow.h"
#include "TestSupport.h"

#include <cstdlib>
#include <fstream>
#include <iterator>

#include <nuski/agent/agent_bridge.h>

using namespace JsonUtil;
using namespace nuski::ui;
using namespace nuski::window;

namespace {
std::filesystem::path selfPath;

void sendFrame(Object frame)
{
    frame["jsonrpc"] = "2.0";
    std::cout << toCompactJson(frame) << '\n' << std::flush;
}

// The helper echoes requests and accepts scripted replies in any order.
int fakeEngine(int protocol)
{
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto request = parseObject(line);
        if (!request)
            return 1;
        const auto method = getStringOr(*request, "method");
        const auto& id = request->at("id");
        if (method == "hello")
            sendFrame({{"id", id}, {"result", Object{{"protocol_version", protocol}, {"engine_version", "test"}}}});
        else if (method == "deliver") {
            sendFrame(*getObject(*request, "params"));
            sendFrame({{"id", id}, {"result", Object{}}});
        } else if (method == "data.status")
            sendFrame({{"id", id}, {"result", Object{}}});
        else
            sendFrame({{"method", "progress"}, {"params", *request}});
    }
    return 0;
}

struct Request {
    std::string id;
    Object params;
};

struct Scene {
    nuski::EventLoop loop;
    MainWindowHost host{loop, true, false};
    MainWindow& main = *host.view();
    EngineClient& engine = main.engine();
    UiContext& ctx = host.session()->context();
    OverlayStack& stack = host.session()->root();
    LineEdit& target = get<LineEdit>("targetEdit");
    ClosableTabBar& tabs = get<ClosableTabBar>("investigationTabs");
    std::vector<Object> requests;
    nuski::ScopedConnection echo = engine.progressReceived.connect([this](const Object& data) {
        if (data.contains("method"))
            requests.push_back(data);
    });

    explicit Scene(const char* protocol = "6")
    {
#ifdef _WIN32
        REQUIRE(_putenv_s("WHODIS_MAIN_TEST_ENGINE", protocol) == 0);
#else
        REQUIRE(setenv("WHODIS_MAIN_TEST_ENGINE", protocol, 1) == 0);
#endif
        CHECK(!enabled("audit"));
        engine.setEnginePathForTesting(selfPath);
        engine.start();
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return engine.isReady(); }, 3000));
        REQUIRE(host.session()->renderFrame());
        CHECK(status() == "Engine test ready");
    }

    template<class T>
    T& get(std::string_view id)
    {
        auto* widget = dynamic_cast<T*>((stack.top() ? stack.top() : &main)->find(id));
        REQUIRE(widget);
        return *widget;
    }

    bool enabled(std::string_view id)
    {
        auto* action = main.actions().find(id);
        REQUIRE(action);
        return action->enabled;
    }

    void trigger(std::string_view id) { REQUIRE(main.actions().trigger(id)); }
    std::string_view status() { return get<StatusBar>("mainStatus").segmentText("message"); }

    void key(Key key, std::uint8_t mods = ModNone)
    {
        KeyEvent event;
        event.key = key;
        event.mods = mods;
        event.pressed = true;
        ctx.dispatch(stack, event);
    }

    void click(std::string_view id)
    {
        auto& button = get<Button>(id);
        REQUIRE(button.visible && button.states.enabled);
        button.activate(ctx);
    }

    Request request(std::string_view method)
    {
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return !requests.empty(); }, 3000));
        const auto data = requests.front();
        requests.erase(requests.begin());
        REQUIRE(getString(data, "method") == method);
        const auto* params = getObject(data, "params");
        return {getStringOr(data, "id"), params ? *params : Object{}};
    }

    void reply(const Request& req, Object result)
    {
        const auto ack = engine.request("deliver", {{"id", req.id}, {"result", std::move(result)}});
        bool done = false;
        auto connection = engine.responseReceived.connect([&](const auto& id, const auto&, const auto&) {
            if (id == ack)
                done = true;
        });
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return done; }, 3000));
    }

    void parse(std::string input, std::string kind = "registrable_domain", std::string echoed = {})
    {
        target.setText(input);
        auto req = request("parse");
        input = trimAscii(input);
        CHECK(getString(req.params, "input") == input);
        reply(req, {{"input", echoed.empty() ? input : echoed}, {"subject", Object{{"kind", kind}}}});
    }

    void finish(const Request& run, std::string token, bool raw = false)
    {
        const auto input = getStringList(run.params, "targets").at(0);
        Object report{{"schema_version", 6}, {"operation", run.params.at("operation")},
                      {"subject", Object{{"canonical", input}}}};
        if (getString(run.params, "operation") == "registration")
            report["registration"] = Object{{"object", Object{{"registrar", "Test Registrar"}}}};
        Object item{{"input", input}, {"report", report}, {"raw_omitted", raw}, {"raw_available", raw}};
        reply(run, {{"items", Array{item}}, {"token", token}});
    }

    void lookup(const std::string& name, std::string token)
    {
        parse(name);
        ctx.focus(&target);
        key(Key::Return);
        finish(request("run"), token);
        CHECK(main.currentToken() == token);
    }

    void pick(const std::filesystem::path& path)
    {
        main.setSaveFilePicker([this, path](const FileDialogOptions& options) {
            CHECK(options.defaultName == main.currentResult().currentTarget() + ".json");
            CHECK(options.filters.size() >= 6);
            return path.string();
        });
    }

    void audit(bool dark)
    {
        ctx.theme = Appearance::toThemeTokens(Appearance::themedPalette(Appearance::defaultLightPalette(), dark));
        nuski::agent::AgentBridge bridge(stack, ctx, 900, 640);
        REQUIRE(bridge.settle());
        REQUIRE(bridge.hasCoherentPixels());
        auto report = bridge.auditPassive();
        if (!report.violations.empty())
            std::cerr << report.toJson().serialize() << '\n';
        CHECK(!report.incomplete);
        CHECK(report.passed);
        CHECK(report.violations.empty());
    }
};

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file);
    return {std::istreambuf_iterator<char>(file), {}};
}

TEST_CASE("Stale validation, DNS-only subjects, busy requests and independent save destinations")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.target.setText("first.example");
    auto stale = s.request("parse");
    s.target.setText("");
    s.reply(stale, {{"input", "first.example"}, {"subject", Object{{"kind", "registrable_domain"}}}});
    CHECK(s.target.tooltip.empty());
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("_service.example.com", "dns_name");
    CHECK(s.enabled("dns.compare") && !s.enabled("dns.transfer"));
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("example.com", "registrable_domain", "first.example");
    s.key(Key::Return);
    CHECK(!s.target.readOnly);
    s.parse("first.example");
    s.key(Key::Return);
    REQUIRE(s.target.readOnly);
    CHECK(s.get<ProgressBar>("operationProgress").indeterminate());
    s.main.currentResult().investigateRequested.emit("ignored.example");
    CHECK(s.target.text() == "first.example");
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "registration");
    CHECK(!run.params.contains("investigation"));
    s.finish(run, "one");
    CHECK(s.status() == "Operation complete.");
    CHECK(s.enabled("saveCurrent") && s.enabled("copyFullResultAction"));
    s.pick(settings.dir() / "one.YML");
    s.key(Key::S, ModCtrl);
    auto one = s.request("export");
    CHECK(getString(one.params, "format") == "yaml");
    s.pick(settings.dir() / "two.md");
    s.click("toolbar.saveCurrent");
    auto two = s.request("export");
    CHECK(getString(two.params, "format") == "markdown");
    s.reply(two, {{"content", "second"}});
    s.reply(one, {{"content", "first"}});
    CHECK(readFile(settings.dir() / "one.YML") == "first");
    CHECK(readFile(settings.dir() / "two.md") == "second");
}

TEST_CASE("Copy Selection follows query and result selections without an intervening frame")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup("first.example", "one");
    REQUIRE(!s.enabled("copySelectionAction"));
    s.target.select(0, 5);
    s.key(Key::C, ModCtrl);
    CHECK(s.status() == "Copied selection.");
    CHECK(s.ctx.paste() == "first");
    s.trigger("copyFullResultAction");
    CHECK(s.ctx.paste() == s.main.currentResult().fullResultText());
    s.key(Key::Right);
    REQUIRE(!s.enabled("copySelectionAction"));
    s.key(Key::A, ModCtrl);
    CHECK(s.enabled("copySelectionAction"));
    CHECK(s.get<Button>("toolbar.copySelectionAction").states.enabled);
    s.key(Key::C, ModCtrl);
    CHECK(s.status() == "Copied selection.");
    CHECK(s.ctx.paste() == "first.example");

    s.key(Key::Right);
    REQUIRE(!s.enabled("copySelectionAction"));
    auto& grid = s.get<DataGridView>("overviewTree");
    std::size_t row = 0;
    while (row < grid.rowCount() && grid.row(row).cells.at(0).text != "Registrar")
        ++row;
    REQUIRE(row < grid.rowCount());
    grid.selectCell(row, 1);
    REQUIRE(s.main.currentResult().selectionText() == "Test Registrar");
    CHECK(s.enabled("copySelectionAction"));
    s.key(Key::C, ModCtrl);
    CHECK(s.ctx.paste() == "Test Registrar");
    s.ctx.focus(&grid);
    s.ctx.copy("");
    s.key(Key::C, ModCtrl);
    CHECK(s.ctx.paste() == "Test Registrar");
}

TEST_CASE("Whitespace around a valid target does not restart validation after lookup")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup(" example.com ", "one");
    CHECK(s.main.currentResult().currentTarget() == "example.com");
    CHECK(s.target.text() == " example.com ");
    CHECK(s.enabled("dns.transfer"));
    CHECK(!WhodisTest::waitUntil(s.loop, [&] { return !s.requests.empty(); }, 350));
    CHECK(s.status() == "Operation complete.");
}

TEST_CASE("DNS transfer requires confirmation and DNS tools dispatch their own operations")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.parse("example.com");
    s.trigger("dns.transfer");
    auto* prompt = dynamic_cast<ConfirmDialog*>(s.stack.top());
    REQUIRE(prompt);
    prompt->reject();
    CHECK(!s.stack.top());
    CHECK(!s.target.readOnly);
    s.trigger("dns.transfer");
    prompt = dynamic_cast<ConfirmDialog*>(s.stack.top());
    REQUIRE(prompt);
    prompt->accept();
    CHECK(!s.stack.top());
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "dns.transfer");
    CHECK(run.params.at("targets") == Value(Array{"example.com"}));
    s.finish(run, "transfer");
    for (auto operation : {"dns.compare", "dns.trace"}) {
        s.trigger(operation);
        run = s.request("run");
        CHECK(getString(run.params, "operation") == operation);
        s.finish(run, operation);
    }
}

TEST_CASE("DNS chips, subject defaults, custom types and per-tab resolver settings")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    auto& bar = s.get<FlexBox>("dnsWorkbench");
    CHECK(!bar.visible);
    s.click("dnsQuery");
    CHECK(bar.visible);
    for (const std::string type : {"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "HTTPS", "DNSKEY", "DS", "TLSA", "PTR"})
        CHECK(s.get<Button>("dnsType" + type).accessibleName == type);
    s.parse("192.0.2.1", "ip");
    CHECK(s.get<Button>("dnsTypePTR").states.checked);
    s.click("runDNS");
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "dns.query");
    CHECK(getObject(run.params, "dns")->at("types") == Value(Array{"PTR"}));
    s.finish(run, "ip");
    s.parse("example.com");
    CHECK(!s.get<Button>("dnsTypePTR").states.checked);
    s.click("runDNS");
    run = s.request("run");
    CHECK(getObject(run.params, "dns")->at("types") == Value(Array{"A", "AAAA"}));
    s.finish(run, "domain");
    s.click("dnsTypeTXT");
    auto& custom = s.get<LineEdit>("dnsCustomTypes");
    custom.setText("srv, txt NAPTR");
    auto& resolver = s.get<EditableComboBox>("dnsResolver");
    resolver.setText("system");
    s.click("dnssecToggle");
    s.ctx.focus(&custom);
    s.key(Key::Return);
    run = s.request("run");
    const auto& dns = *getObject(run.params, "dns");
    CHECK(dns.at("types") == Value(Array{"A", "AAAA", "TXT", "SRV", "NAPTR"}));
    CHECK(dns.at("resolvers") == Value(Array{"system"}));
    CHECK(getBoolOr(*getObject(dns, "edns"), "dnssec"));
    s.finish(run, "custom");
    for (auto id : {"dnsTypeA", "dnsTypeAAAA", "dnsTypeTXT"})
        s.click(id);
    custom.setText("");
    s.click("runDNS");
    CHECK(s.status() == "Select or enter at least one DNS record type.");
    custom.setText("srv");
    s.key(Key::T, ModCtrl);
    CHECK(!bar.visible && custom.text().empty() && resolver.text() == "Advanced default");
    s.tabs.select(0);
    CHECK(bar.visible && custom.text() == "srv" && resolver.text() == "system");
    CHECK(s.get<CheckBox>("dnssecToggle").states.checked);
    s.target.setText("");
    CHECK(!s.get<Button>("runDNS").states.enabled);
    s.click("dnsQuery");
    CHECK(!bar.visible);
}

TEST_CASE("History shortcuts and privacy export use the active entry")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.lookup("first.example", "one");
    s.lookup("second.example", "two");
    s.key(Key::Left, ModAlt);
    CHECK(s.main.currentResult().currentTarget() == "first.example");
    CHECK(s.target.text() == "first.example");
    s.key(Key::Right, ModAlt);
    CHECK(s.main.currentToken() == "two");
    s.key(Key::T, ModCtrl);
    CHECK(s.tabs.tabCount() == 2 && s.target.text().empty());
    s.lookup("third.example", "three");
    s.tabs.select(0);
    CHECK(s.target.text() == "second.example");
    s.key(Key::Left, ModAlt);
    s.pick(settings.dir() / "private.json");
    s.trigger("saveRedacted");
    auto save = s.request("export");
    CHECK(getString(save.params, "token") == "one");
    CHECK(getBoolOr(save.params, "privacy_redact"));
    s.reply(save, {{"content", "redacted"}});
    CHECK(readFile(settings.dir() / "private.json") == "redacted");
    s.key(Key::W, ModCtrl);
    CHECK(s.tabs.tabCount() == 1 && s.target.text() == "third.example");
    s.key(Key::W, ModCtrl);
    CHECK(s.tabs.tabCount() == 1 && s.target.text().empty());
    CHECK(!s.enabled("saveCurrent") && !s.enabled("saveRedacted"));
}

TEST_CASE("Background pivot and raw replies stay with the original tab")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.main.currentResult().pivotRequested.emit("mail.example", "inspect");
    REQUIRE(s.tabs.tabCount() == 2);
    auto& result = s.main.currentResult();
    s.tabs.select(0);
    auto run = s.request("run");
    CHECK(getString(run.params, "operation") == "inspect");
    s.finish(run, "background", true);
    auto raw = s.request("raw");
    CHECK(!result.hasRawSource());
    CHECK(getString(raw.params, "token") == "background");
    s.reply(raw, {{"token", "background"}, {"raw_sources", Array{Object{{"content", "source"}}}}});
    CHECK(result.currentRawSource() == "source");
    CHECK(s.tabs.currentIndex() == 0 && !s.main.currentResult().hasRawSource());
    s.tabs.select(1);
    CHECK(s.target.text() == "mail.example");
    auto path = settings.dir() / "out.raw.txt";
    s.pick(path);
    s.trigger("saveRedacted");
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->accessibleName == "Could not save");
    s.stack.close(s.ctx);
    CHECK(!std::filesystem::exists(path));
    s.trigger("saveCurrent");
    CHECK(readFile(path) == "source");
    result.pivotRequested.emit("192.0.2.1", "dns.query");
    CHECK(s.get<Widget>("dnsWorkbench").visible);
    auto query = s.request("run");
    CHECK(getObject(query.params, "dns")->at("types") == Value(Array{"PTR"}));
    s.key(Key::W, ModCtrl);
    CHECK(getString(s.request("cancel").params, "request_id") == query.id);
    s.engine.engineUnavailable.emit("offline");
    CHECK(s.main.currentToken().empty());
}

TEST_CASE("Saved opt-ins are ignored and resetting network policy preserves session enrichments")
{
    WhodisTest::TempSettingsGuard settings;
    Object options{{"timeout_ms", 23000}, {"network_policy", Object{{"allow_private", true}}},
                   {"enrichments", Array{"legacy"}}, {"refresh_bootstrap", true},
                   {"investigation", Object{{"enrichments", Array{"ct", "otx", "rpki"}}}}};
    Object values{{"advanced/options", options}, {"main/geometry", Array{1000, 710}}};
    REQUIRE(nuski::core::AtomicFile::write(settings.settingsPath(),
        toCompactJson(Object{{"schema_version", 1}, {"values", values}})));
    Scene s;
    CHECK(s.host.session()->window().logicalWidth() == 1000);
    auto& advanced = s.main.advanced();
    auto& banner = s.get<Widget>("networkPolicyBanner");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    CHECK(getNumberOr(advanced.options(), "timeout_ms") == 23000);
    CHECK(!advanced.options().contains("refresh_bootstrap"));
    CHECK(!getObject(advanced.options(), "investigation")->contains("enrichments"));
    s.trigger("advanced");
    s.click("allowPrivateNetworkCheck");
    s.click("advanced.cancel");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    s.click("toolbar.advanced");
    s.click("allowPrivateNetworkCheck");
    s.click("ctEnrichmentCheck");
    s.click("dnssec");
    s.click("advanced.ok");
    CHECK(banner.visible && advanced.hasNonDefaultNetworkPolicy());
    CHECK(s.get<CheckBox>("dnssecToggle").states.checked);
    s.click("dnsQuery");
    REQUIRE(banner.visible && s.get<Widget>("dnsWorkbench").visible);
    s.audit(false);
    s.audit(true);
    s.click("resetNetworkPolicy");
    CHECK(!banner.visible && !advanced.hasNonDefaultNetworkPolicy());
    CHECK(getObject(advanced.options(), "investigation")->at("enrichments") == Value(Array{"ct"}));
    const auto stored = SettingsStore().getAdvancedOptions();
    REQUIRE(stored && isObject(*stored));
    CHECK(!hasKey(*stored, "network_policy"));
    CHECK(!getObject(*asObject(*stored), "investigation")->contains("enrichments"));
}

TEST_CASE("Batch closes independently and main close releases secondary windows")
{
    WhodisTest::TempSettingsGuard settings;
    SettingsStore store;
    store.setValue("main/geometry", Array{639, 800});
    REQUIRE(store.flush());
    Scene s("5");
    CHECK(!s.enabled("audit"));
    CHECK(s.host.session()->window().logicalWidth() == 900);
    s.key(Key::B, ModCtrl);
    auto* batch = s.main.batchWindow();
    REQUIRE(batch && batch->view());
    nuski::WeakRef first(*batch->view());
    batch->close();
    CHECK(!first.alive() && s.host.view() == &s.main);
    s.lookup("test.example", "five");
    CHECK(s.enabled("saveCurrent") && !s.enabled("saveRedacted"));
    s.click("openBatch");
    nuski::WeakRef second(*s.main.batchWindow()->view());
    s.key(Key::F1);
    REQUIRE(s.main.helpWindow().isOpen());
    nuski::WeakRef help(*s.main.helpWindow().dialog());
    s.host.close();
    CHECK(!second.alive() && !help.alive());
    CHECK(SettingsStore().getValue("main/geometry") == Value(Array{900, 640}));
}

TEST_CASE("About shows version and license notices and Ctrl+Q requests a window close")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    s.trigger("about");
    auto* about = dynamic_cast<ModalDialog*>(s.stack.top());
    REQUIRE(about && about->accessibleName == "About Whodis");
    REQUIRE(!about->body.children().empty());
    const auto& text = about->body.children().front()->accessibleName;
    CHECK(text.find("Whodis " WHODIS_GUI_VERSION) != std::string::npos);
    CHECK(text.find("MIT ©") != std::string::npos);
    CHECK(text.find("Nuski") != std::string::npos);
    CHECK(text.find("Unicode License v3") != std::string::npos);
    s.stack.close(s.ctx);
    int requests = 0;
    auto connection = s.main.closeRequested.connect([&] { ++requests; });
    s.key(Key::Q, ModCtrl);
    CHECK(requests == 1);
}

TEST_CASE("Command palette, comparison, snapshot and help workflows pass both theme audits")
{
    WhodisTest::TempSettingsGuard settings;
    Scene s;
    CHECK(!s.enabled("compareTabs"));
    s.lookup("one.example", "one");
    s.key(Key::T, ModCtrl);
    s.lookup("two.example", "two");
    REQUIRE(s.enabled("compareTabs"));
    s.key(Key::K, ModCtrl);
    auto& search = s.get<LineEdit>("paletteQuery");
    auto& list = s.get<DataGridView>("paletteCommands");
    search.setText("Command Palette");
    CHECK(list.rowCount() == 0);
    search.setText("Recent ·");
    REQUIRE(list.rowCount() == 2);
    CHECK(list.row(0).cells.at(0).text == "Recent · two.example");
    search.setText("Compare Tabs");
    s.key(Key::Return);
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->semanticId == "compareDialog");
    s.click("compareClose");
    s.trigger("audit");
    REQUIRE(s.stack.top());
    CHECK(s.stack.top()->semanticId == "snapshotAuditDialog");
    s.reply(s.request("snapshot.list"), {{"snapshots", Array{}}});
    s.click("auditClose");
    s.key(Key::F1);
    REQUIRE(s.main.helpWindow().isOpen());
    CHECK(s.main.helpWindow().dialog()->topicCount() > 0);
    s.main.helpWindow().closeWindow();
    REQUIRE(!s.stack.top());
    s.audit(false);
    s.audit(true);
}
} // namespace

int main(int, char** argv)
{
    if (auto* version = std::getenv("WHODIS_MAIN_TEST_ENGINE"))
        return fakeEngine(std::atoi(version));
    selfPath = std::filesystem::absolute(argv[0]);
    return WhodisTest::runAllTests();
}
