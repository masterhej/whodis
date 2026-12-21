#include "AdvancedDialog.h"
#include "CommandPaletteDialog.h"
#include "CompareDialog.h"
#include "DataGridView.h"
#include "EngineClient.h"
#include "TestSupport.h"
#include "WorkbenchControls.h"

#include <cstdlib>

#include <nuski/agent/agent_bridge.h>
#include <nuski/ui/rich_controls.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
struct Scene {
    nuski::HeadlessEventLoop loop;
    std::unique_ptr<WindowSession> session = WindowSession::createHeadless(loop);
    OverlayStack& stack = session->root();
    UiContext& ctx = session->context();

    template<class T>
    T& get(std::string_view id)
    {
        REQUIRE(stack.top());
        auto* widget = dynamic_cast<T*>(stack.top()->find(id));
        REQUIRE(widget);
        return *widget;
    }

    void click(std::string_view id)
    {
        auto& button = get<Button>(id);
        REQUIRE(button.states.enabled);
        button.activate(ctx);
    }

    void key(Key key)
    {
        KeyEvent event;
        event.key = key;
        event.pressed = true;
        ctx.dispatch(stack, event);
    }

    void audit()
    {
        nuski::agent::AgentBridge bridge(stack, ctx, 1200, 900);
        REQUIRE(bridge.settle());
        REQUIRE(bridge.hasCoherentPixels());
        const auto report = bridge.auditPassive();
        for (const auto& violation : report.violations)
            std::cerr << violation.semanticId << " " << violation.audit << " " << violation.message << " " << violation.actual << " " << Value(violation.details).serialize() << '\n';
        CHECK(!report.incomplete);
        CHECK(report.passed);
        CHECK(report.violations.empty());
    }
};

Object investigation(const AdvancedDialog& dialog)
{
    return *getObject(dialog.options(), "investigation");
}

const Array providers{
    Object{{"id", "otx"}, {"label", "AlienVault OTX"}, {"purpose", "Threat context"},
           {"tier", "core"}, {"targets", Array{"domain", "ipv4"}}},
    Object{{"id", "more"}, {"label", "Another service"}, {"purpose", "History"},
           {"tier", "more"}, {"targets", Array{"domain"}}}
};

std::filesystem::path selfPath;

// The child echoes requests as progress notifications before returning each dataset.
int runEngine()
{
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto request = parseObject(line);
        if (!request)
            return 1;
        const auto method = getStringOr(*request, "method");
        Object result;
        if (method == "hello") {
            result["protocol_version"] = 6;
        } else {
            std::cout << Value(Object{{"jsonrpc", "2.0"}, {"method", "progress"}, {"params", *request}}).serialize() << '\n';
            const bool status = method == "data.status";
            const auto name = status ? "aws" : method == "data.refresh" ? "gcp" : "cloudflare";
            result["providers"] = Array{Object{{"provider", name}, {"count", status ? 17 : 23}}};
            if (method == "data.refresh")
                result["warnings"] = Array{"one feed unavailable", "stale"};
        }
        std::cout << Value(Object{{"jsonrpc", "2.0"}, {"id", request->at("id")}, {"result", result}}).serialize()
                  << '\n' << std::flush;
    }
    return 0;
}
} // namespace

TEST_CASE("Advanced lookup validates a private draft and commits only on OK")
{
    Scene scene;
    AdvancedDialog dialog;
    const Object defaults{{"protocol", "auto"}, {"fallback", "unavailable"}, {"timeout_ms", 15000},
                          {"dns", Object{{"strategy", "first"}}},
                          {"investigation", Object{{"related_limit", 25}, {"link_providers", Array{"core"}}}}};
    CHECK(dialog.options() == defaults);
    int accepted = 0;
    auto connection = dialog.accepted.connect([&] { ++accepted; });
    dialog.open(scene.stack, scene.ctx);
    scene.audit();
    auto& scroll = scene.get<ScrollArea>("advancedScroll");
    CHECK(scroll.maximum() > 0);
    scroll.scrollTo(scroll.maximum());
    scene.audit();
    auto& ok = scene.get<Button>("advanced.ok");
    auto& protocol = scene.get<DynamicComboBox>("protocol");
    auto& server = scene.get<LineEdit>("server");
    auto& link = scene.get<LineEdit>("investigationLink");
    auto& endpoint = scene.get<LineEdit>("otxEndpoint");
    CHECK(!server.states.enabled);
    CHECK(!scene.get<Button>("chooseResearchLinks").states.enabled);
    CHECK(protocol.selectByData("rwhois"));
    CHECK(server.states.enabled);
    CHECK(!ok.states.enabled);
    CHECK(ok.tooltip == "RWhois requires a direct server.");
    scene.audit();
    server.setText(" ns.example ");
    CHECK(ok.states.enabled);
    CHECK(protocol.selectByData("auto"));
    CHECK(!server.states.enabled && server.text().empty());

    for (const auto* invalid : {"http://x/{type}/{value}", "https://x/{type}", "https://x/{value}",
                                "https://user@x/{type}/{value}", "https:///{type}/{value}"}) {
        link.setText(invalid);
        CHECK(!ok.states.enabled);
        CHECK(ok.tooltip == "The custom research link must be off or an HTTPS template containing {type} and {value}.");
    }
    link.setText("https://example.org/{type}?q={value}");
    CHECK(ok.states.enabled);
    for (const auto* invalid : {"http://x", "https://u@x", "https://x?q", "https://x#f", "https://x?"}) {
        endpoint.setText(invalid);
        CHECK(!ok.states.enabled);
        CHECK(ok.tooltip == "The OTX endpoint must be an HTTPS URL without credentials, query, or fragment.");
    }
    endpoint.setText("https://x/api/v1");
    CHECK(ok.states.enabled && ok.tooltip.empty());
    scene.get<CheckBox>("allowPrivateNetworkCheck").setChecked(true);
    CHECK(dialog.options() == defaults);
    scene.click("advanced.cancel");
    CHECK(!scene.stack.top());
    CHECK(dialog.options() == defaults);
    CHECK(accepted == 0);

    dialog.setOptions({{"resolver", "system"}, {"server", "ignored"}, {"timeout_ms", 800000.0},
                       {"diagnose", Object{{"remote", true}}}, {"investigation", Object{{"related_limit", 0}}}});
    CHECK(!dialog.options().contains("server"));
    dialog.open(scene.stack, scene.ctx);
    CHECK(scene.get<LineEdit>("resolvers").text() == "system");
    CHECK(scene.get<CheckBox>("globalping").states.checked);
    CHECK(scene.get<SpinBox>("timeout").value() == 600);
    CHECK(scene.get<SpinBox>("relatedLimit").value() == 1);
    scene.get<SpinBox>("timeout").setValue(19);
    scene.get<SpinBox>("relatedLimit").setValue(150);
    scene.get<DynamicComboBox>("protocol").selectByData("rdap");
    scene.get<LineEdit>("server").setText(" host ");
    scene.get<DynamicComboBox>("fallback").selectByData("any-error");
    scene.get<LineEdit>("resolvers").setText(" system, , tls://dns.example,");
    scene.get<DynamicComboBox>("strategy").selectByData("consensus");
    scene.get<CheckBox>("dnssec").setChecked(true);
    scene.get<CheckBox>("trace").setChecked(true);
    scene.get<LineEdit>("investigationLink").setText(" https://example.org/{type}/{value} ");
    scene.get<LineEdit>("otxEndpoint").setText(" https://x/api/v1 ");
    scene.click("advanced.ok");
    CHECK(accepted == 1);
    const auto options = dialog.options();
    CHECK(getString(options, "protocol") == "rdap");
    CHECK(getString(options, "server") == "host");
    CHECK(getString(options, "fallback") == "any-error");
    CHECK(getInt64(options, "timeout_ms") == 19000);
    CHECK(getInt64(investigation(dialog), "related_limit") == 100);
    CHECK(getString(investigation(dialog), "external_link_template") == "https://example.org/{type}/{value}");
    CHECK(getString(investigation(dialog), "otx_endpoint") == "https://x/api/v1");
    const Object dns{{"resolvers", Array{"system", "tls://dns.example"}}, {"strategy", "consensus"},
                     {"edns", Object{{"dnssec", true}}}, {"globalping", true}};
    CHECK(options.at("dns") == Value(dns));
    CHECK(options.at("diagnose") == Value(Object{{"remote", true}, {"trace", true}}));
    dialog.setOptions(options);
    CHECK(dialog.options() == options);
    dialog.open(scene.stack, scene.ctx);
    scene.get<CheckBox>("trace").setChecked(false);
    scene.stack.close(scene.ctx);
    CHECK(dialog.options() == options);
}

TEST_CASE("serializesResearchLinkSelection including collapsed groups and nested dismissal")
{
    Scene scene;
    AdvancedDialog dialog;
    dialog.setInvestigationLinkProviders(providers);
    dialog.setOptions({{"investigation", Object{{"link_providers", Array{" ALL "}}}}});
    CHECK(investigation(dialog).at("link_providers") == Value(Array{"all"}));
    auto& form = dialog.open(scene.stack, scene.ctx);
    scene.click("chooseResearchLinks");
    scene.audit();
    auto& tree = scene.get<DataGridView>("researchServices");
    REQUIRE(tree.rowCount() == 4);
    CHECK(tree.role == SemanticRole::Tree);
    CHECK(tree.columns().size() == 3);
    CHECK(tree.row(0).cells[0].text == "Core");
    CHECK(tree.row(2).cells[0].text == "More");
    CHECK(tree.row(0).cells[0].bold && !tree.row(0).selectable);
    CHECK(tree.row(1).checked && tree.row(3).checked);
    CHECK(tree.row(1).cells[1].text == "DOMAIN, IPV4");
    CHECK(tree.row(1).cells[2].text == "Threat context");
    scene.click("research.off");
    scene.stack.close(scene.ctx);
    REQUIRE(scene.stack.top() == &form);
    CHECK(scene.get<Label>("researchLinksSummary").accessibleName == "All services");
    scene.click("chooseResearchLinks");
    auto& grid = scene.get<DataGridView>("researchServices");
    grid.setExpanded(0, false);
    scene.click("research.off");
    grid.selectRow(2);
    scene.ctx.focus(&grid);
    scene.key(Key::Space);
    scene.click("research.ok");
    REQUIRE(scene.stack.top() == &form);
    CHECK(scene.get<Label>("researchLinksSummary").accessibleName == "Custom (1)");
    CHECK(investigation(dialog).at("link_providers") == Value(Array{"all"}));
    scene.click("advanced.ok");
    CHECK(investigation(dialog).at("link_providers") == Value(Array{"more"}));
    for (const std::string mode : {"core", "all", "off"}) {
        dialog.open(scene.stack, scene.ctx);
        scene.click("chooseResearchLinks");
        scene.click("research." + mode);
        scene.click("research.ok");
        scene.click("advanced.ok");
        CHECK(investigation(dialog).at("link_providers") == Value(Array{mode}));
    }
    dialog.setOptions({{"investigation", Object{{"external_link_template", "off"}}}});
    CHECK(getString(investigation(dialog), "external_link_template") == "off");
    CHECK(!investigation(dialog).contains("link_providers"));
    dialog.open(scene.stack, scene.ctx);
    CHECK(!scene.get<Button>("chooseResearchLinks").states.enabled);
    CHECK(scene.get<Label>("researchLinksSummary").accessibleName == "Off");
    scene.click("advanced.cancel");
}

TEST_CASE("advancedDialogControlsCloudEnrichmentAndNetworkPolicyOptIns")
{
    Scene scene;
    AdvancedDialog dialog;
    CHECK(!dialog.hasNonDefaultNetworkPolicy());
    CHECK(!dialog.options().contains("network_policy"));
    CHECK(!investigation(dialog).contains("cloud_ranges"));
    dialog.open(scene.stack, scene.ctx);
    for (const auto* id : {"otxEnrichmentCheck", "rpkiEnrichmentCheck", "ctEnrichmentCheck",
                           "allowPrivateNetworkCheck", "allowInsecureHTTPCheck", "cloudRangesCheck", "refreshBootstrap"})
        CHECK(!scene.get<CheckBox>(id).states.checked);
    for (const auto* id : {"cloudRangesCheck", "rpkiEnrichmentCheck", "ctEnrichmentCheck",
                           "allowPrivateNetworkCheck", "refreshBootstrap"})
        scene.click(id);
    scene.click("advanced.ok");
    CHECK(dialog.hasNonDefaultNetworkPolicy());
    CHECK(investigation(dialog).at("enrichments") == Value(Array{"rpki", "ct"}));
    CHECK(dialog.options().at("network_policy") == Value(Object{{"allow_private", true}, {"allow_insecure_http", false}}));
    CHECK(getBoolOr(dialog.options(), "refresh_bootstrap"));
    auto options = dialog.options();
    options["enrichments"] = Array{"legacy"};
    ensureObject(options, "investigation")["enrichments"] = Array{"OTX", "rpki", "ct"};
    ensureObject(options, "network_policy")["allow_insecure_http"] = true;
    dialog.setOptions(options);
    CHECK(investigation(dialog).at("enrichments") == Value(Array{"otx", "rpki", "ct"}));
    CHECK(getBoolOr(*getObject(dialog.options(), "network_policy"), "allow_insecure_http"));
    const auto saved = dialog.persistentOptions();
    CHECK(!saved.contains("network_policy") && !saved.contains("refresh_bootstrap") && !saved.contains("enrichments"));
    CHECK(!getObject(saved, "investigation")->contains("enrichments"));
    CHECK(getBoolOr(*getObject(saved, "investigation"), "cloud_ranges"));
    dialog.setOptions({{"network_policy", Object{{"allow_insecure_http", true}}}});
    CHECK(dialog.hasNonDefaultNetworkPolicy());
    dialog.setOptions(saved);
    CHECK(!dialog.hasNonDefaultNetworkPolicy());

    dialog.setCloudRangeStatus({Object{{"provider", "aws"}, {"count", 42.0}}}, "refresh warning");
    dialog.open(scene.stack, scene.ctx);
    const auto& label = scene.get<Label>("cloudRangeStatusLabel");
    CHECK(label.accessibleName == "refresh warning — Datasets: aws (42 ranges)");
    CHECK(label.tooltip == label.accessibleName);
    int refreshes = 0, imports = 0;
    auto refresh = dialog.refreshCloudRangesRequested.connect([&] { ++refreshes; });
    auto import = dialog.importCloudRangesRequested.connect([&](const std::string& path, const std::string& name) {
        ++imports;
        CHECK(path == "ranges.json");
        CHECK(name == "cloudflare");
    });
    scene.click("refreshCloudRangesButton");
    CHECK(refreshes == 1);
    dialog.setFilePickerForTesting([] { return "ranges.json"; });
    scene.click("importCloudRangesButton");
    scene.audit();
    CHECK(scene.get<LineEdit>("providerName").text() == "aws");
    scene.click("provider.cancel");
    CHECK(imports == 0);
    scene.click("importCloudRangesButton");
    scene.get<LineEdit>("providerName").setText(" cloudflare ");
    scene.click("provider.ok");
    CHECK(imports == 1);
    scene.click("advanced.cancel");
}

TEST_CASE("advancedDialogUsesEngineForCloudDatasetStatusAndRefresh and imports")
{
#ifdef _WIN32
    REQUIRE(_putenv_s("WHODIS_DIALOG_TEST_ENGINE", "1") == 0);
#else
    REQUIRE(setenv("WHODIS_DIALOG_TEST_ENGINE", "1", 1) == 0);
#endif
    nuski::EventLoop loop;
    EngineClient engine(loop);
    engine.setEnginePathForTesting(selfPath);
    std::vector<Object> requests;
    auto connection = engine.progressReceived.connect([&](const Object& request) { requests.push_back(request); });
    Scene scene;
    AdvancedDialog dialog;
    dialog.setEngineClient(&engine);
    dialog.open(scene.stack, scene.ctx);
    const auto& label = scene.get<Label>("cloudRangeStatusLabel");
    engine.start();
    REQUIRE(WhodisTest::waitUntil(loop, [&] { return label.accessibleName == "Datasets: aws (17 ranges)"; }, 3000));
    REQUIRE(requests.size() == 1);
    CHECK(getString(requests[0], "method") == "data.status");
    dialog.setEngineClient(&engine);
    REQUIRE(WhodisTest::waitUntil(loop, [&] { return requests.size() == 2; }, 3000));
    CHECK(getString(requests[1], "method") == "data.status");
    scene.click("refreshCloudRangesButton");
    CHECK(label.accessibleName.starts_with("Refreshing"));
    REQUIRE(WhodisTest::waitUntil(loop, [&] {
        return label.accessibleName == "one feed unavailable; stale — Datasets: gcp (23 ranges)";
    }, 3000));
    REQUIRE(requests.size() == 3);
    CHECK(getString(requests[2], "method") == "data.refresh");
    dialog.setFilePickerForTesting([] { return "ranges.json"; });
    scene.click("importCloudRangesButton");
    scene.get<LineEdit>("providerName").setText("cloudflare");
    scene.click("provider.ok");
    CHECK(label.accessibleName.starts_with("Importing"));
    REQUIRE(WhodisTest::waitUntil(loop, [&] { return label.accessibleName == "Datasets: cloudflare (23 ranges)"; }, 3000));
    REQUIRE(requests.size() == 4);
    CHECK(getString(requests[3], "method") == "data.import");
    CHECK(requests[3].at("params") == Value(Object{{"path", "ranges.json"}, {"provider", "cloudflare"}}));
    engine.requestFailed.emit("5", "data.refresh", "offline");
    CHECK(label.accessibleName == "offline — Datasets: cloudflare (23 ranges)");
    engine.requestFailed.emit("6", "lookup", "unrelated");
    CHECK(label.accessibleName.starts_with("offline"));
    dialog.setEngineClient(nullptr);
    engine.responseReceived.emit("7", "data.status", Object{});
    CHECK(label.accessibleName.starts_with("offline"));
    scene.click("advanced.cancel");
}

TEST_CASE("paletteFiltersAndRuns skips disabled commands without wrapping")
{
    Scene scene;
    auto& parent = scene.stack.push(std::make_unique<ModalDialog>("Parent"), scene.ctx);
    CommandPaletteDialog palette;
    int executed = 0;
    palette.addCommand("Disabled", [&] { executed = -1; }, false);
    palette.addCommand("Lookup", [&] { executed = 1; });
    palette.addCommand("Disabled again", [&] { executed = -1; }, false);
    palette.addCommand("Recent · example.com", [&] {
        CHECK(scene.stack.top() == &parent);
        executed = 2;
    });
    palette.run(scene.stack, scene.ctx);
    scene.audit();
    auto& edit = scene.get<LineEdit>("paletteQuery");
    auto& list = scene.get<DataGridView>("paletteCommands");
    CHECK(scene.ctx.focused() == &edit);
    CHECK(list.currentRow() == 1);
    scene.key(Key::Down);
    CHECK(list.currentRow() == 3);
    scene.key(Key::Down);
    CHECK(list.currentRow() == 3);
    scene.key(Key::Up);
    scene.key(Key::Up);
    CHECK(list.currentRow() == 1);
    edit.setText("disabled");
    CHECK(list.rowCount() == 2 && !list.hasSelection());
    scene.key(Key::Return);
    REQUIRE(scene.stack.top() != &parent);
    CHECK(executed == 0);
    edit.setText(" AMPLe. ");
    REQUIRE(list.rowCount() == 1);
    CHECK(list.row(0).cells[0].text == "Recent · example.com");
    scene.key(Key::Return);
    CHECK(executed == 2);
    REQUIRE(scene.stack.top() == &parent);
    palette.run(scene.stack, scene.ctx);
    scene.get<DataGridView>("paletteCommands").cellActivated.emit(1, 0);
    CHECK(executed == 1);
    REQUIRE(scene.stack.top() == &parent);
    palette.run(scene.stack, scene.ctx);
    scene.key(Key::Escape);
    CHECK(scene.stack.top() == &parent);
    CHECK(executed == 1);
}

TEST_CASE("compareHighlightsDifferences with either selector")
{
    WhodisTest::TempSettingsGuard settings;
    Scene scene;
    const auto item = [](std::string registrar) {
        Object object{{"registrar", registrar}, {"dnssec", "signed"},
                      {"nameservers", Array{registrar == "Alpha" ? "NS.Example." : "ns.example"}}};
        Object report{{"registration", Object{{"object", object}}}, {"operation", "lookup"}};
        if (registrar == "Beta")
            report["subject"] = Object{{"canonical", "canonical.example"}};
        return Object{{"input", "example.org"}, {"report", report}};
    };
    const std::vector items{item("Alpha"), item("Beta"), item("Alpha")};
    CompareDialog::open(scene.stack, scene.ctx, items);
    scene.audit();
    auto& left = scene.get<DynamicComboBox>("compareLeft");
    auto& right = scene.get<DynamicComboBox>("compareRight");
    CHECK(left.bounds.width == right.bounds.width && left.bounds.width > 0);
    CHECK(left.currentText() == "1 · example.org   lookup");
    CHECK(right.currentText() == "2 · canonical.example   lookup");
    auto& table = scene.get<DataGridView>("sideBySideTable");
    REQUIRE(table.rowCount() == 9);
    CHECK(table.row(0).cells[1].text.find("Alpha") != std::string::npos);
    CHECK(table.row(0).cells[2].text.find("Beta") != std::string::npos);
    const nuski::Color amber{235, 166, 30, 85};
    for (const auto& cell : table.row(0).cells) {
        CHECK(cell.background == amber);
        CHECK(cell.tooltip == "Different");
    }
    CHECK(table.row(0).cells[0].bold && !table.row(0).cells[1].bold);
    CHECK(!table.row(2).cells[1].background);
    CHECK(table.row(3).cells[1].text == "ns.example");
    CHECK(!table.row(3).cells[1].background);
    right.select(2);
    CHECK(!table.row(0).cells[1].background);
    CHECK(table.columns()[2].title == right.currentText());
    left.select(1);
    CHECK(table.row(0).cells[1].background == amber);
    CHECK(table.columns()[1].title == left.currentText());
    scene.click("compareClose");
    CHECK(!scene.stack.top());
    CompareDialog::open(scene.stack, scene.ctx, items, 2);
    CHECK(scene.get<DynamicComboBox>("compareLeft").currentIndex() == 2);
    CHECK(scene.get<DynamicComboBox>("compareRight").currentIndex() == 0);
    scene.stack.close(scene.ctx);
    CHECK(!scene.stack.top());
}

int main(int, char** argv)
{
    if (std::getenv("WHODIS_DIALOG_TEST_ENGINE"))
        return runEngine();
    selfPath = std::filesystem::absolute(argv[0]);
    return WhodisTest::runAllTests();
}
