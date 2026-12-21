#include "SnapshotAuditDialog.h"

#include "EngineClient.h"
#include "ResultWidget.h"
#include "TestSupport.h"

#include <cstdlib>
#include <deque>
#include <fstream>

#include <nuski/agent/agent_bridge.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
std::filesystem::path selfPath;

void send(Object frame)
{
    frame["jsonrpc"] = "2.0";
    std::cout << Value(std::move(frame)).serialize() << '\n' << std::flush;
}

// Echo requests as progress so the parent can inspect the actual wire parameters.
int runEngine()
{
    Array snapshots{Object{{"id", "new"}, {"label", "Latest"}, {"targets", Array{"example.org"}},
                           {"created_at", "today"}}, Object{{"id", "old"}}};
    const Object subject{{"canonical", "example.org"}};
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto request = parseObject(line);
        if (!request)
            return 1;
        const auto method = getStringOr(*request, "method");
        const auto& id = request->at("id");
        const auto* params = getObject(*request, "params");
        if (method != "hello")
            send({{"method", "progress"}, {"params", *request}});
        Object result;
        if (method == "hello") {
            result["protocol_version"] = 6;
        } else if (method == "snapshot.list") {
            result["snapshots"] = snapshots;
        } else if (method == "snapshot.save") {
            if (getString(*params, "label") == "fail") {
                send({{"id", id}, {"error", Object{{"code", -32000}, {"message", "Save failed."}}}});
                continue;
            }
            result["id"] = "new";
        } else if (method == "snapshot.show") {
            Array reports{Object{{"subject", subject}}};
            if (getString(*params, "reference") == "new")
                reports.emplace_back(Object{{"subject", Object{{"canonical", "second.example"}}}});
            result["batch"] = Object{{"reports", reports}};
        } else if (method == "snapshot.export") {
            result["content"] = "{\"id\":\"new\"}";
        } else if (method == "snapshot.remove") {
            snapshots.clear();
            result["removed"] = true;
        } else if (method == "diff.run") {
            // Leave the default live replay pending until the dialog cancels it.
            if (getBoolOr(*params, "live") && !getBoolOr(*params, "allow_custom_endpoints"))
                continue;
            result["changes"] = Array{Object{{"path", "dns"}, {"kind", "modified"},
                                              {"before", Array{"a"}}, {"after", Array{"b"}}}};
            result["warnings"] = Array{"cached"};
        } else if (method == "check.run") {
            result["results"] = Array{Object{{"rule_id", "tls"}, {"subject", subject}, {"status", "failed"},
                                              {"severity", "high"}, {"message", "Expired"}, {"evidence", Array{"cert"}}}};
            result["summary"] = "one rule\none failure";
            result["errors"] = Array{"missing data"};
        }
        send({{"id", id}, {"result", result}});
    }
    return 0;
}

struct Scene {
    WhodisTest::TempSettingsGuard settings;
    nuski::EventLoop loop;
    EngineClient engine{loop};
    std::deque<Object> requests;
    nuski::ScopedConnection progress = engine.progressReceived.connect(
        [this](const Object& request) { requests.push_back(request); });
    nuski::HeadlessEventLoop uiLoop;
    std::unique_ptr<WindowSession> session = WindowSession::createHeadless(uiLoop, {.width = 1200, .height = 900});
    OverlayStack& stack = session->root();
    UiContext& ctx = session->context();

    Scene()
    {
        engine.setEnginePathForTesting(selfPath);
        engine.start();
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return engine.isReady(); }, 3000));
    }

    template<class T>
    T& get(std::string_view id)
    {
        REQUIRE(stack.top());
        auto* item = dynamic_cast<T*>(stack.top()->find(id));
        REQUIRE(item);
        return *item;
    }

    DynamicComboBox& combo(std::string_view id) { return get<DynamicComboBox>(id); }
    std::string status() { return get<Label>("auditStatus").accessibleName; }
    void tab(std::size_t index) { get<ClosableTabBar>("auditTabs").select(index); }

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

    Object next(std::string_view method)
    {
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return !requests.empty(); }, 3000));
        auto request = std::move(requests.front());
        requests.pop_front();
        REQUIRE(getString(request, "method") == method);
        return request;
    }

    Object completed(std::string_view method)
    {
        const auto& pages = get<StackBox>("auditPages");
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return pages.states.enabled; }, 3000));
        const auto request = next(method);
        const auto* params = getObject(request, "params");
        return params ? *params : Object{};
    }

    SnapshotAuditDialog& open(std::string token = "active", SnapshotAuditDialog::PivotCallback pivot = {})
    {
        auto& dialog = SnapshotAuditDialog::open(stack, ctx, &engine, std::move(token), std::move(pivot));
        CHECK(dialog.preferred.width == 980 && dialog.preferred.height == 690);
        CHECK(dialog.heading.accessibleName == "Snapshots, Diff and Policy Check");
        CHECK(get<ClosableTabBar>("auditTabs").tabCount() == 3);
        CHECK(!get<StackBox>("auditPages").states.enabled);
        CHECK(status() == "Working…");
        completed("snapshot.list");
        CHECK(status() == "2 saved snapshots");
        return dialog;
    }

    void audit()
    {
        nuski::agent::AgentBridge bridge(stack, ctx, 1200, 900);
        REQUIRE(bridge.settle());
        REQUIRE(bridge.hasCoherentPixels());
        const auto report = bridge.auditPassive();
        for (const auto& violation : report.violations)
            std::cerr << violation.semanticId << " " << violation.audit << " " << violation.message
                      << " " << violation.actual << " " << Value(violation.details).serialize() << '\n';
        CHECK(!report.incomplete);
        CHECK(report.passed);
        CHECK(report.violations.empty());
    }
};
} // namespace

TEST_CASE("snapshotAuditRequestsAndRenders lists, saves, selects reports and forwards pivots")
{
    Scene scene;
    for (bool investigate : {false, true}) {
        std::string target, operation;
        auto& dialog = scene.open("active", [&](const std::string& name, const std::string& op) {
            CHECK(!scene.stack.top());
            target = name;
            operation = op;
        });
        scene.audit();
        auto& selector = scene.combo("snapshotSelector");
        CHECK(selector.count() == 2);
        CHECK(selector.currentText() == "Latest  example.org  today  new");
        for (auto id : {"showSnapshot", "exportSnapshot", "removeSnapshot"})
            CHECK(scene.get<Button>(id).states.enabled);
        auto& label = scene.get<LineEdit>("snapshotLabel");
        label.setText("fail");
        scene.click("saveSnapshot");
        scene.completed("snapshot.save");
        CHECK(scene.status() == "Save failed.");
        label.setText("  Baseline  ");
        scene.click("saveSnapshot");
        scene.get<Button>("refreshSnapshots").clicked.emit();
        scene.engine.requestFailed.emit("unrelated", "snapshot.save", "ignored");
        CHECK(scene.status() == "Working…");
        const auto saved = scene.completed("snapshot.save");
        CHECK(getString(saved, "token") == "active");
        CHECK(getString(saved, "label") == "Baseline");
        scene.completed("snapshot.list");

        scene.click("showSnapshot");
        CHECK(getString(scene.completed("snapshot.show"), "reference") == "new");
        auto& reports = scene.combo("snapshotReport");
        auto& result = scene.get<ResultWidget>("snapshotResult");
        CHECK(reports.visible && reports.count() == 2);
        CHECK(result.currentTarget() == "example.org");
        reports.select(1);
        CHECK(result.currentTarget() == "second.example");
        scene.audit();
        selector.select(1);
        CHECK(!reports.visible && reports.count() == 0);
        CHECK(result.currentTarget().empty());
        scene.click("showSnapshot");
        CHECK(getString(scene.completed("snapshot.show"), "reference") == "old");
        CHECK(!reports.visible && reports.count() == 1);
        CHECK(result.currentTarget() == "example.org");

        int signals = 0;
        bool accepted = false;
        auto finish = dialog.finished.connect([&](bool ok) { accepted = ok; });
        auto pivot = dialog.pivotRequested.connect([&](const std::string& name, const std::string& op) {
            ++signals;
            CHECK(name == "related.example");
            CHECK(op == (investigate ? "investigate" : "dns"));
        });
        if (investigate)
            result.investigateRequested.emit("related.example");
        else
            result.pivotRequested.emit("related.example", "dns");
        CHECK(accepted && signals == 1 && !scene.stack.top());
        CHECK(target == "related.example");
        CHECK(operation == (investigate ? "investigate" : "dns"));
    }
}

TEST_CASE("snapshot diff renders changes and scopes endpoint consent to the selected replay")
{
    Scene scene;
    scene.open();
    scene.tab(1);
    auto& before = scene.combo("diffBefore");
    auto& after = scene.combo("diffAfter");
    auto& allow = scene.get<CheckBox>("allowCustomEndpoints");
    CHECK(!allow.states.enabled && !allow.states.checked);
    CHECK(before.currentIndex() == 1 && after.currentIndex() == 0);
    scene.click("runDiff");
    const auto diff = scene.completed("diff.run");
    CHECK(getString(diff, "before") == "old");
    CHECK(getString(diff, "after") == "new");
    CHECK(getBool(diff, "live") == false);
    CHECK(getBool(diff, "allow_custom_endpoints") == false);
    auto& table = scene.get<DataGridView>("diffTable");
    REQUIRE(table.rowCount() == 1);
    const auto& cells = table.row(0).cells;
    REQUIRE(cells.size() == 4);
    CHECK(cells[0].text == "dns" && cells[1].text == "modified");
    CHECK(cells[2].text == "a" && cells[3].text == "b");
    CHECK((cells[2].background == nuski::blend({210, 60, 55, 60}, scene.ctx.theme.surface)));
    CHECK((cells[3].background == nuski::blend({20, 177, 80, 60}, scene.ctx.theme.surface)));
    CHECK(scene.status() == "1 changes  cached");
    scene.audit();

    scene.click("diffLive");
    CHECK(allow.states.enabled && !after.states.enabled);
    scene.click("allowCustomEndpoints");
    before.select(0);
    CHECK(!allow.states.checked);
    scene.click("allowCustomEndpoints");
    scene.click("diffLive");
    CHECK(!allow.states.checked && !allow.states.enabled && after.states.enabled);
    scene.click("diffLive");
    CHECK(!allow.states.checked);
    scene.click("allowCustomEndpoints");
    scene.click("runDiff");
    CHECK(table.rowCount() == 0);
    const auto live = scene.completed("diff.run");
    CHECK(getString(live, "before") == "new");
    CHECK(getBool(live, "live") == true && getBool(live, "allow_custom_endpoints") == true);
    CHECK(!live.contains("after"));
    scene.tab(0);
    scene.click("refreshSnapshots");
    scene.completed("snapshot.list");
    CHECK(!allow.states.checked);
    scene.click("auditClose");
    CHECK(!scene.stack.top());
}

TEST_CASE("Close, Escape and scrim cancel only the outstanding live diff")
{
    Scene scene;
    for (int mode = 0; mode < 3; ++mode) {
        scene.open();
        scene.tab(1);
        scene.click("diffLive");
        scene.click("runDiff");
        const auto pending = scene.next("diff.run");
        CHECK(scene.status() == "Working…");
        scene.tab(0);
        if (mode == 0) {
            scene.click("auditClose");
        } else if (mode == 1) {
            scene.key(Key::Escape);
        } else {
            REQUIRE(scene.session->renderFrame());
            REQUIRE(!contains(scene.stack.top()->bounds, 1, 1));
            scene.ctx.dispatch(scene.stack, PointerButtonEvent{1, 1, MouseButton::Left, true});
            scene.ctx.dispatch(scene.stack, PointerButtonEvent{1, 1, MouseButton::Left, false});
        }
        REQUIRE(!scene.stack.top());
        const auto cancel = scene.next("cancel");
        REQUIRE(getObject(cancel, "params"));
        CHECK(getString(*getObject(cancel, "params"), "request_id") == getString(pending, "id"));
    }
    scene.open();
    scene.tab(1);
    scene.click("diffLive");
    scene.tab(0);
    scene.click("refreshSnapshots");
    scene.click("auditClose");
    scene.next("snapshot.list");
    scene.open();
}

TEST_CASE("policy checks use token or snapshot and enforce the YAML byte limit on load and submission")
{
    Scene scene;
    auto& dialog = scene.open();
    scene.tab(2);
    auto& source = scene.combo("checkSource");
    auto& against = scene.combo("checkAgainst");
    auto& scrutiny = scene.combo("scrutiny");
    auto& policy = scene.get<TextEdit>("policyYaml");
    CHECK(source.count() == 3 && source.currentText() == "Active result");
    CHECK(against.count() == 3 && against.currentText() == "No baseline");
    CHECK(scrutiny.currentIndex() == 1 && scrutiny.currentText() == "standard");
    scene.audit();
    const auto path = scene.settings.dir() / "policy.yaml";
    dialog.setOpenPickerForTesting([&] { return path.string(); });
    const auto error = "Cannot read policy. The file must be at most 2 MiB.";
    policy.setText("previous");
    scene.click("loadPolicy");
    CHECK(scene.status() == error && policy.text() == "previous");
    const std::string oversized = std::string((2 << 20) - 1, 'x') + "é";
    REQUIRE(nuski::core::AtomicFile::write(path, oversized));
    scene.click("loadPolicy");
    CHECK(scene.status() == error && policy.text() == "previous");
    policy.setText(oversized);
    scene.click("runCheck");
    CHECK(scene.status() == error && scene.get<StackBox>("auditPages").states.enabled);
    REQUIRE(nuski::core::AtomicFile::write(path, "name: demo\n"));
    scene.click("loadPolicy");
    CHECK(policy.text() == "name: demo\n");
    scrutiny.select(2);
    against.select(2);
    scene.click("runCheck");
    const auto check = scene.completed("check.run");
    CHECK(getString(check, "token") == "active" && !check.contains("snapshot"));
    CHECK(getString(check, "against") == "old");
    CHECK(getString(check, "policy_yaml") == "name: demo\n");
    CHECK(getString(check, "scrutiny") == "strict");
    auto& table = scene.get<DataGridView>("policyTable");
    REQUIRE(table.rowCount() == 1 && table.row(0).cells.size() == 6);
    const auto& cells = table.row(0).cells;
    CHECK(cells[0].text == "tls" && cells[1].text == "example.org");
    CHECK(cells[2].text == "failed" && cells[3].text == "high");
    CHECK(cells[4].text == "Expired" && cells[5].text == "cert");
    CHECK(scene.status() == "one rule   one failure   missing data");
    scene.audit();

    source.select(1);
    against.select(0);
    policy.setText(" \n ");
    scene.click("runCheck");
    CHECK(table.rowCount() == 0);
    const auto snapshot = scene.completed("check.run");
    CHECK(getString(snapshot, "snapshot") == "new" && !snapshot.contains("token"));
    CHECK(!snapshot.contains("against") && !snapshot.contains("policy_yaml"));
}

TEST_CASE("snapshot export, import and safe nested removal refresh all five selectors")
{
    Scene scene;
    auto& parent = scene.stack.push(std::make_unique<ModalDialog>("Parent"), scene.ctx);
    auto& dialog = scene.open("");
    CHECK(!scene.get<Button>("saveSnapshot").states.enabled);
    CHECK(scene.combo("checkSource").currentData() == "new");
    const auto path = scene.settings.dir() / "snapshot.json";
    dialog.setSavePickerForTesting([&] { return path.string(); });
    dialog.setOpenPickerForTesting([&] { return path.string(); });
    REQUIRE(nuski::core::AtomicFile::write(path, "previous content"));
    scene.click("exportSnapshot");
    CHECK(getString(scene.completed("snapshot.export"), "reference") == "new");
    CHECK(scene.status() == "Snapshot exported.");
    std::ifstream input(path, std::ios::binary);
    std::string text;
    std::getline(input, text);
    CHECK(text == "{\"id\":\"new\"}");
    scene.get<LineEdit>("snapshotLabel").setText("  imported ");
    scene.click("importSnapshot");
    const auto imported = scene.completed("snapshot.import");
    CHECK(getString(imported, "path") == path.string());
    CHECK(getString(imported, "label") == "imported");
    scene.completed("snapshot.list");

    scene.click("removeSnapshot");
    REQUIRE(dynamic_cast<ConfirmDialog*>(scene.stack.top()));
    scene.key(Key::Escape);
    REQUIRE(scene.stack.top() == &dialog);
    scene.click("removeSnapshot");
    scene.key(Key::Return);
    REQUIRE(scene.stack.top() == &dialog);
    CHECK(scene.status() == "2 saved snapshots");
    scene.click("removeSnapshot");
    auto* prompt = dynamic_cast<ConfirmDialog*>(scene.stack.top());
    REQUIRE(prompt);
    CHECK(prompt->heading.accessibleName == "Remove snapshot");
    auto* selected = dynamic_cast<DynamicComboBox*>(dialog.find("snapshotSelector"));
    REQUIRE(selected);
    selected->select(1);
    prompt->accept();
    REQUIRE(scene.stack.top() == &dialog);
    CHECK(getString(scene.completed("snapshot.remove"), "reference") == "new");
    scene.completed("snapshot.list");
    CHECK(scene.status() == "0 saved snapshots");
    for (auto id : {"showSnapshot", "exportSnapshot", "removeSnapshot"})
        CHECK(!scene.get<Button>(id).states.enabled);
    for (auto id : {"snapshotSelector", "diffBefore", "diffAfter", "checkSource"})
        CHECK(scene.combo(id).count() == 0);
    CHECK(scene.combo("checkAgainst").count() == 1);
    scene.tab(1);
    scene.click("runDiff");
    CHECK(scene.status() == "Select snapshots first.");
    scene.tab(2);
    scene.click("runCheck");
    CHECK(scene.status() == "Choose a snapshot or run an investigation first.");
    scene.click("auditClose");
    CHECK(scene.stack.top() == &parent);
}

int main(int, char** argv)
{
    if (std::getenv("WHODIS_AUDIT_TEST_ENGINE"))
        return runEngine();
#ifdef _WIN32
    if (_putenv_s("WHODIS_AUDIT_TEST_ENGINE", "1") != 0)
#else
    if (setenv("WHODIS_AUDIT_TEST_ENGINE", "1", 1) != 0)
#endif
        return 1;
    selfPath = std::filesystem::absolute(argv[0]);
    return WhodisTest::runAllTests();
}
