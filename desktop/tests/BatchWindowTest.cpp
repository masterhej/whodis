#include "BatchWindow.h"
#include "EngineClient.h"
#include "TestSupport.h"

#include <cstdlib>
#include <fstream>
#include <iterator>

#include <nuski/agent/agent_bridge.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
using Model = BatchTableModel;
std::filesystem::path selfPath;

void sendFrame(Object frame)
{
    frame["jsonrpc"] = "2.0";
    std::cout << Value(std::move(frame)).serialize() << '\n' << std::flush;
}

// Echo real requests as progress. A test-only RPC schedules a frame and acknowledges
// it after delivery, so tests can observe intermediate states without sleeps.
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
        } else
            sendFrame({{"method", "progress"}, {"params", *request}});
    }
    return 0;
}

struct Request {
    std::string id;
    Object params;
};

struct Scene {
    WhodisTest::TempSettingsGuard settings;
    nuski::EventLoop loop;
    EngineClient engine{loop};
    Object options;
    BatchWindowHost host{loop, &engine, [this] { return options; }, {}, true};
    BatchWindow& batch = *host.view();
    DataGridView& grid = get<DataGridView>("batchResultsTable");
    ResultWidget& result = get<ResultWidget>("batchResult");
    std::vector<Object> requests;
    std::size_t next = 0;
    nuski::ScopedConnection echo = engine.progressReceived.connect([this](const Object& data) {
        if (data.contains("method"))
            requests.push_back(data);
    });

    explicit Scene(const char* protocol = "6")
    {
#ifdef _WIN32
        REQUIRE(_putenv_s("WHODIS_BATCH_TEST_ENGINE", protocol) == 0);
#else
        REQUIRE(setenv("WHODIS_BATCH_TEST_ENGINE", protocol, 1) == 0);
#endif
        CHECK(!get<Button>("batchStart").states.enabled);
        engine.setEnginePathForTesting(selfPath);
        engine.start();
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return engine.isReady(); }, 3000));
        REQUIRE(host.session()->renderFrame());
        CHECK(get<Button>("batchStart").states.enabled);
        CHECK(!get<Button>("batchRetry").states.enabled);
        CHECK(!get<Button>("batchExport").states.enabled);
        CHECK(!get<Button>("batchCancel").visible);
    }

    template<class T>
    T& get(std::string_view id)
    {
        auto* widget = dynamic_cast<T*>(batch.find(id));
        REQUIRE(widget);
        return *widget;
    }

    std::string_view status() { return get<StatusBar>("batchStatus").segmentText("message"); }
    std::string cell(int row, int col = Model::TargetColumn) { return grid.row(row).cells.at(col).text; }

    void click(std::string_view id)
    {
        auto& button = get<Button>(id);
        REQUIRE(button.visible && button.states.enabled);
        button.activate(host.session()->context());
    }

    Request request(std::string_view method)
    {
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return requests.size() > next; }, 3000));
        const auto& data = requests.at(next++);
        REQUIRE(getString(data, "method") == method);
        REQUIRE(getObject(data, "params"));
        return {getStringOr(data, "id"), *getObject(data, "params")};
    }

    Request start(std::string text)
    {
        get<TextEdit>("batchTargets").setText(std::move(text));
        click("batchStart");
        return request("run");
    }

    void deliver(Object frame)
    {
        const auto id = engine.request("deliver", frame);
        bool done = false;
        auto ack = engine.responseReceived.connect([&](const auto& received, const auto&, const auto&) {
            if (received == id)
                done = true;
        });
        REQUIRE(WhodisTest::waitUntil(loop, [&] { return done; }, 3000));
    }

    void reply(const Request& req, Object result)
    {
        deliver({{"id", req.id}, {"result", std::move(result)}});
    }

    void fail(const Request& req, const std::string& message)
    {
        deliver({{"id", req.id}, {"error", Object{{"message", message}}}});
    }

    void finish(const Request& req, Array items, const std::string& token = "token")
    {
        reply(req, {{"items", std::move(items)}, {"token", token}});
    }

    void stream(const Request& req, int index, const Object& item, int completed, bool wrapped = false)
    {
        Object payload{{"request_id", req.id}, {"index", index}, {"item", item}, {"completed", completed}};
        if (wrapped)
            payload = Object{{"params", payload}};
        deliver({{"method", "item"}, {"params", payload}});
    }

    Request save(const std::string& name)
    {
        batch.setSaveFilePicker([path = (settings.dir() / name).string()](const auto& options) {
            CHECK(options.defaultName == "whodis-results.csv");
            CHECK(options.filters.size() == 4);
            return path;
        });
        click("batchExport");
        return request("export");
    }

    std::string read(const std::string& name)
    {
        std::ifstream file(settings.dir() / name, std::ios::binary);
        REQUIRE(file);
        return {std::istreambuf_iterator<char>(file), {}};
    }

    void audit()
    {
        auto& session = *host.session();
        nuski::agent::AgentBridge bridge(session.root(), session.context(), 1050, 720);
        REQUIRE(bridge.settle());
        REQUIRE(bridge.hasCoherentPixels());
        const auto report = bridge.auditPassive();
        for (const auto& issue : report.violations)
            std::cerr << issue.semanticId << " " << issue.audit << " " << issue.message
                      << " " << issue.actual << " " << Value(issue.details).serialize() << '\n';
        CHECK(!report.incomplete);
        CHECK(report.passed);
        CHECK(report.violations.empty());
    }
};

Object item(std::string input, std::string error = {}, Object report = {})
{
    report["target"] = input;
    if (!error.empty())
        report["errors"] = Array{Object{{"message", error}}};
    return {{"input", input}, {"report", std::move(report)}};
}

Object json(std::string_view text)
{
    auto object = parseObject(text);
    REQUIRE(object);
    return *object;
}

TEST_CASE("batchUsesCurrentOptionsAndRefreshesSelectedReport and exports out of order")
{
    Scene s;
    auto& mode = s.get<DynamicComboBox>("batchMode");
    REQUIRE(mode.selectByData("investigate"));
    s.options = json(R"({"timeout_ms":15000,"dns":{"globalping":true},"investigation":{"enrichments":["otx"]}})");
    auto first = s.start("first.example\nno-report.example");
    CHECK(first.params.at("dns") == s.options.at("dns"));
    CHECK(first.params.at("investigation") == s.options.at("investigation"));
    CHECK(getNumber(first.params, "timeout_ms") == 30000);
    CHECK(getNumber(first.params, "workers") == 4);
    s.grid.selectRow(0);
    const Object empty{{"input", "no-report.example"}};
    s.finish(first, {item("first.example", "Try again"), empty}, "result-1");
    CHECK(s.result.currentTarget() == "first.example");
    CHECK(s.result.fullResultText().find("Try again") != std::string::npos);
    s.options.clear();
    REQUIRE(mode.selectByData("diagnose"));
    s.get<SpinBox>("batchJobs").setValue(7);
    s.click("batchRetry");
    auto retry = s.request("run");
    CHECK(getString(retry.params, "base_token") == "result-1");
    CHECK(getString(retry.params, "operation") == "investigate");
    CHECK(getNumber(retry.params, "workers") == 7);
    CHECK(!retry.params.contains("dns") && !retry.params.contains("investigation"));
    s.finish(retry, {item("first.example"), empty}, "result-2");
    CHECK(s.result.currentTarget() == "first.example");
    CHECK(s.result.fullResultText().find("Try again") == std::string::npos);
    s.grid.selectRow(1);
    CHECK(s.result.currentTarget().empty());

    auto csv = s.save("first.csv");
    auto tsv = s.save("second.TSV");
    CHECK(getString(csv.params, "format") == "csv");
    CHECK(getString(tsv.params, "format") == "tsv");
    CHECK(!csv.params.contains("privacy_redact"));
    s.reply(tsv, {{"content", "second\tfile"}});
    s.reply(csv, {{"content", "first,file"}});
    CHECK(s.read("first.csv") == "first,file");
    CHECK(s.read("second.TSV") == "second\tfile");
    CHECK(s.status() == "Exported " + (s.settings.dir() / "first.csv").string());
}

TEST_CASE("batchFailureSettlesQueuedRows without enabling tokenless retries")
{
    Scene s;
    auto run = s.start("first.example\nsecond.example");
    s.fail(run, "Batch fixture failed");
    CHECK(s.status() == "Batch fixture failed");
    REQUIRE(s.grid.rowCount() == 2);
    for (int row : {0, 1}) {
        CHECK(s.cell(row, Model::StateColumn) == "Failed");
        CHECK(s.cell(row, Model::ErrorColumn) == "Batch fixture failed");
    }
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    auto next = s.start("first.example");
    s.finish(next, {item("first.example", "offline")}, "");
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    CHECK(!s.get<Button>("batchExport").states.enabled);
}

TEST_CASE("batch columns resize during and after lookup unless custom widths were saved")
{
    Scene s;
    auto targetWidth = [&](float width) {
        s.grid.arrange({0, 0, width, 200});
        return s.grid.columns()[Model::TargetColumn].width;
    };
    auto run = s.start("first.example");
    const auto narrow = targetWidth(900);
    CHECK(targetWidth(1400) > narrow);
    s.finish(run, {item("first.example")});
    const auto wide = targetWidth(1400);
    CHECK(targetWidth(900) < wide);

    s.grid.setColumnWidth(Model::TargetColumn, 211);
    REQUIRE(s.grid.saveWidths());
    auto next = s.start("next.example");
    CHECK(targetWidth(1400) == 211);
    s.finish(next, {item("next.example")});
    CHECK(targetWidth(900) == 211);
}

TEST_CASE("short canceled runs and retries keep streamed rows and retry only reported errors")
{
    Scene s;
    auto run = s.start("first.example\nfailed.example\nstreamed.example\nqueued.example");
    s.stream(run, 2, item("streamed.example"), 1);
    s.click("batchCancel");
    CHECK(getString(s.request("cancel").params, "request_id") == run.id);
    s.reply(run, {{"canceled", true}, {"token", "partial"},
                  {"items", Array{item("first.example"), item("failed.example", "offline")}}});
    REQUIRE(s.grid.rowCount() == 4);
    CHECK(s.status() == "Batch canceled.");
    CHECK(s.cell(1, Model::StateColumn) == "Failed");
    CHECK(s.cell(2, Model::StateColumn) == "Complete");
    CHECK(s.cell(3, Model::StateColumn) == "Canceled");

    s.click("batchRetry");
    auto retry = s.request("run");
    CHECK(getString(retry.params, "base_token") == "partial");
    CHECK(retry.params.at("replace_indices") == Array{1});
    CHECK(retry.params.at("targets") == Array({"failed.example"}));
    s.click("batchCancel");
    CHECK(getString(s.request("cancel").params, "request_id") == retry.id);
    s.reply(retry, {{"canceled", true}, {"token", "updated"}, {"items", Array{item("failed.example")}}});
    REQUIRE(s.grid.rowCount() == 4);
    CHECK(s.status() == "Batch canceled.");
    CHECK(s.cell(0) == "first.example");
    CHECK(s.result.currentTarget() == "first.example");
    CHECK(s.cell(1) == "failed.example");
    CHECK(s.cell(1, Model::StateColumn) == "Complete");
    CHECK(s.cell(2, Model::StateColumn) == "Complete");
    CHECK(s.cell(3, Model::StateColumn) == "Canceled");
    CHECK(s.get<Button>("batchExport").states.enabled);
    CHECK(!s.get<Button>("batchRetry").states.enabled);
}

TEST_CASE("batch completion selects a visible report when the selected result stops matching")
{
    Scene s;
    auto run = s.start("selected.example\nother.example");
    s.stream(run, 0, item("selected.example", "offline"), 1);
    REQUIRE(s.get<DynamicComboBox>("batchStatusFilter").selectByData(std::to_string(Model::ErrorStatus)));
    s.grid.selectRow(0);
    CHECK(s.result.currentTarget() == "selected.example");
    s.finish(run, {item("selected.example"), item("other.example", "timeout")});
    REQUIRE(s.grid.rowCount() == 1);
    CHECK(s.grid.currentRow() == 0);
    CHECK(s.result.currentTarget() == "other.example");
}

TEST_CASE("engine unavailable mid-retry settles pending rows and invalidates the previous token")
{
    Scene s;
    auto run = s.start("first.example\nsecond.example");
    s.finish(run, {item("first.example", "offline"), item("second.example", "offline")});
    s.click("batchRetry");
    auto retry = s.request("run");
    s.stream(retry, 0, item("first.example"), 1);
    s.engine.request("deliver", {{"method", "item"}, {"params", Array{}}});
    REQUIRE(WhodisTest::waitUntil(s.loop, [&] { return !s.engine.isReady(); }, 3000));
    CHECK(s.status() == "The Whodis engine returned invalid data.");
    CHECK(s.cell(0, Model::StateColumn) == "Complete");
    CHECK(s.cell(1, Model::StateColumn) == "Failed");
    CHECK(s.cell(1, Model::ErrorColumn) == s.status());
    CHECK(s.grid.columns()[0].sortable);
    CHECK(!s.get<ProgressBar>("batchProgress").visible);
    CHECK(!s.get<Button>("batchCancel").visible);
    CHECK(!s.get<Button>("batchStart").states.enabled);
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    CHECK(!s.get<Button>("batchExport").states.enabled);
    s.engine.start();
    REQUIRE(WhodisTest::waitUntil(s.loop, [&] { return s.engine.isReady(); }, 3000));
    CHECK(s.get<Button>("batchStart").states.enabled);
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    CHECK(!s.get<Button>("batchExport").states.enabled);
}

TEST_CASE("batchStreamsItemsFiltersSortsRetriesAndRedactsExports")
{
    Scene s;
    s.audit();
    auto& search = s.get<LineEdit>("batchSearch");
    auto& filter = s.get<DynamicComboBox>("batchStatusFilter");
    auto& progress = s.get<ProgressBar>("batchProgress");
    s.options["investigation"] = Object{{"related_limit", 4}};
    auto run = s.start("gamma.example\nbeta.example\nalpha.example");
    CHECK(!run.params.contains("investigation"));
    CHECK(progress.visible && !s.grid.columns()[0].sortable);
    CHECK(s.get<TextEdit>("batchTargets").readOnly);
    s.grid.selectRow(1);
    const auto beta = item("beta.example", "beta offline");
    s.stream({"stale", {}}, 1, beta, 1);
    CHECK(s.cell(1, Model::StateColumn) == "Queued");
    s.stream(run, 1, beta, 1);
    CHECK(s.cell(1, Model::StateColumn) == "Failed");
    CHECK(s.result.currentTarget() == "beta.example");
    CHECK(progress.progress() == 1.f / 3);
    s.audit();
    s.deliver({{"method", "progress"}, {"params", Object{{"request_id", run.id}, {"completed", 2}}}});
    CHECK(progress.progress() == 2.f / 3);
    REQUIRE(filter.selectByData(std::to_string(Model::ErrorStatus)));
    REQUIRE(s.grid.rowCount() == 1);
    CHECK(s.cell(0) == "beta.example");
    CHECK(s.grid.currentRow() == 0);
    REQUIRE(filter.selectByData(std::to_string(Model::PendingStatus)));
    CHECK(s.grid.rowCount() == 2);
    CHECK(s.result.currentTarget().empty());
    REQUIRE(filter.selectByData("-1"));
    auto gamma = item("gamma.example", "partial failure", json(R"({"registration":{"object":{"registrar":"Gamma Registrar"}}})"));
    auto alpha = item("alpha.example", {}, json(R"({"registration":{"object":{"registrar":"Alpha Registrar"},
        "route":{"protocol":"rdap"}},"investigation":{"summary":"AlphaStack"}})"));
    s.finish(run, {gamma, beta, alpha}, "streamed-result");
    CHECK(s.status() == "Batch complete: 1 failed, 1 partial.");
    CHECK(!progress.visible && s.grid.columns()[0].sortable);
    for (auto query : {"alpha registrar", "alphastack", "alpha.example"}) {
        search.setText(query);
        REQUIRE(s.grid.rowCount() == 1);
        CHECK(s.cell(0) == "alpha.example");
    }
    search.setText("");
    REQUIRE(filter.selectByData(std::to_string(Model::PartialStatus)));
    REQUIRE(s.grid.rowCount() == 1);
    CHECK(s.cell(0) == "gamma.example");
    REQUIRE(filter.selectByData(std::to_string(Model::OkStatus)));
    REQUIRE(s.grid.rowCount() == 1);
    CHECK(s.cell(0) == "alpha.example");
    REQUIRE(filter.selectByData("-1"));
    s.grid.sortByColumn(Model::TargetColumn, SortOrder::Ascending);
    CHECK(s.cell(0) == "alpha.example");
    CHECK(s.cell(1) == "beta.example");
    CHECK(s.cell(2) == "gamma.example");
    s.grid.selectRow(1);
    s.click("batchRetry");
    auto retry = s.request("run");
    CHECK(retry.params.at("replace_indices") == Array({0, 1}));
    CHECK(retry.params.at("targets") == Array({"gamma.example", "beta.example"}));
    CHECK(s.cell(1, Model::StateColumn) == "Queued for retry");
    auto fixed = item("beta.example");
    s.stream(retry, 1, fixed, 2, true);
    CHECK(s.cell(1, Model::StateColumn) == "Complete");
    CHECK(s.result.fullResultText().find("offline") == std::string::npos);
    s.finish(retry, {gamma, fixed, alpha}, "retry-result");
    CHECK(s.result.currentTarget() == "beta.example");
    s.get<CheckBox>("batchPrivacyRedact").setChecked(true);
    auto save = s.save("private.json");
    CHECK(getString(save.params, "token") == "retry-result");
    CHECK(getString(save.params, "format") == "json");
    CHECK(getBoolOr(save.params, "privacy_redact"));
    s.reply(save, {{"content", "redacted"}});
    CHECK(s.read("private.json") == "redacted");
    s.audit();
}

TEST_CASE("batchFetchesOmittedRawOnDemand and rejects stale raw data")
{
    Scene s;
    auto omitted = [](const std::string& name) {
        auto row = item(name);
        row["raw_omitted"] = true;
        row["raw_available"] = true;
        return row;
    };
    auto run = s.start("first.example\nsecond.example");
    s.finish(run, {omitted("first.example"), omitted("second.example")}, "tok-batch");
    CHECK(!s.result.hasRawSource());
    auto first = s.request("raw");
    CHECK(getString(first.params, "token") == "tok-batch");
    CHECK(getNumber(first.params, "index") == 0);
    s.grid.selectRow(0);
    s.grid.selectRow(1);
    auto second = s.request("raw");
    CHECK(getNumber(second.params, "index") == 1);
    CHECK(getString(second.params, "token") == "tok-batch");
    const std::string raw = "Domain Name: FIRST.EXAMPLE\n";
    const Array sources{Object{{"protocol", "whois"}, {"endpoint", "whois.example"}, {"content", raw}}};
    s.reply(first, {{"token", "tok-batch"}, {"index", 0}, {"raw_sources", sources}});
    CHECK(!s.result.hasRawSource());
    const std::string error = "raw response exceeds the desktop JSON-RPC frame limit";
    s.fail(second, error);
    CHECK(s.status() == error);
    CHECK(!s.result.hasRawSource());
    s.grid.selectRow(0);
    CHECK(s.result.currentRawSource() == raw);
    s.grid.selectRow(1);
    auto wrong = s.request("raw");
    CHECK(getNumber(wrong.params, "index") == 1);
    s.reply(wrong, {{"token", "tok-batch"}, {"index", 0}, {"raw_sources", sources}});
    CHECK(!s.result.hasRawSource());
    s.grid.selectRow(1);
    s.reply(s.request("raw"), {{"token", "old"}, {"index", 1}, {"raw_sources", sources}});
    CHECK(!s.result.hasRawSource());
    s.grid.selectRow(1);
    s.reply(s.request("raw"), {{"token", "tok-batch"}, {"index", 1}, {"raw_sources", sources}});
    CHECK(s.result.currentRawSource() == raw);
    CHECK(s.requests.size() == 6);
}

TEST_CASE("batchCountsAllDNSSectionsDistinguishesPartialAndTracksSortedRows")
{
    Scene s;
    REQUIRE(s.get<DynamicComboBox>("batchMode").selectByData("dns.inventory"));
    auto run = s.start("z-partial.example\nm-complete.example\na-failed.example");
    const auto dns = json(R"({"dns":{
        "inventory":{"records":[{"type":"A","name":"z-partial.example","ttl":300,"value":"192.0.2.1"}]},
        "transfer":{"records":[{"type":"TXT","name":"z-partial.example","ttl":300,"value":"v=spf1 -all"}]},
        "messages":[{"answer":[{"type":"A","name":"z-partial.example.","ttl":120,"value":"192.0.2.1"},
                               {"type":"AAAA","name":"z-partial.example","ttl":300,"value":"2001:db8::1"}],
                     "authority":[{"type":"NS","name":"z-partial.example","value":"ns1.example."}],
                     "additional":[{"type":"A","name":"ns1.example","value":"192.0.2.53"}]}],
        "remote":[{"answers":[{"type":"MX","name":"z-partial.example","value":"10 mail.example."}]}]
    }})");
    const auto partial = item("z-partial.example", "registration timeout", dns);
    const auto complete = item("m-complete.example");
    s.finish(run, {partial, complete, item("a-failed.example", "offline")});
    CHECK(s.result.activeTabName() == "DNS");
    CHECK(s.cell(0, Model::StateColumn) == "Partial");
    CHECK(s.cell(0, Model::DnsRecordsColumn) == "6");
    CHECK(s.cell(0, Model::ErrorColumn) == "registration timeout");
    CHECK(s.cell(1, Model::StateColumn) == "Complete");
    CHECK(s.cell(2, Model::StateColumn) == "Failed");
    s.grid.sortByColumn(Model::TargetColumn, SortOrder::Ascending);
    CHECK(s.cell(0) == "a-failed.example");
    CHECK(s.cell(1) == "m-complete.example");
    CHECK(s.cell(2) == "z-partial.example");
    CHECK(s.grid.currentRow() == 2);
    s.grid.selectRow(0);
    s.click("batchRetry");
    auto retry = s.request("run");
    CHECK(retry.params.at("replace_indices") == Array({0, 2}));
    const auto fixed = item("a-failed.example");
    s.stream(retry, 1, fixed, 1);
    CHECK(s.cell(1) == "m-complete.example");
    CHECK(s.cell(2) == "a-failed.example");
    CHECK(s.cell(2, Model::StateColumn) == "Complete");
    CHECK(s.result.currentTarget() == "a-failed.example");
    s.finish(retry, {item("z-partial.example", {}, dns), complete, fixed});
    CHECK(s.grid.currentRow() == 0);
    CHECK(s.cell(2, Model::DnsRecordsColumn) == "6");
    for (int i : {0, 1, 2})
        CHECK(s.cell(i, Model::StateColumn) == "Complete");
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    CHECK(s.status() == "Batch complete: 0 failures.");
}

TEST_CASE("batchDoesNotMarkEmptyShellsAsPartial")
{
    Scene s;
    auto run = s.start("empty-dns.example\nfailed-msg.example\nempty-diag.example\nempty-inv.example");
    s.finish(run, {
        item("empty-dns.example", "operation failed", json(R"({"dns":{"mode":"query"}})")),
        item("failed-msg.example", "operation failed", json(R"({"dns":{"mode":"query",
             "messages":[{"name":"failed-msg.example","type":"A","error":"i/o timeout"}]}})")),
        item("empty-diag.example", "operation failed", json(R"({"diagnosis":{"domain":"empty-diag.example",
             "dns":{"mode":"inventory","inventory":{"method":"inventory"}},"policies":{}}})")),
        item("empty-inv.example", "operation failed", json(R"({"investigation":{"domain":"empty-inv.example"}})"))
    });
    REQUIRE(s.grid.rowCount() == 4);
    for (int i = 0; i < 4; ++i)
        CHECK(s.cell(i, Model::StateColumn) == "Failed");
    CHECK(s.status() == "Batch complete: 4 failures.");
}

TEST_CASE("import, limits, cancellation, modeless close and geometry")
{
    Scene s;
    auto& editor = s.get<TextEdit>("batchTargets");
    CHECK(editor.monospace);
    editor.setText(" # ignored\n  ");
    s.click("batchStart");
    CHECK(s.status() == "Add at least one target.");
    editor.setText(joinStrings(std::vector<std::string>(1001, "host"), "\n"));
    s.click("batchStart");
    CHECK(s.status() == "Desktop batches support at most 1000 targets. Use the CLI streaming formats for larger jobs.");
    const auto file = s.settings.dir() / "targets.txt";
    int pickerCalls = 0;
    s.batch.setOpenFilePicker([&](const auto&) {
        ++pickerCalls;
        return file.string();
    });
    s.click("batchImport");
    auto& stack = s.host.session()->root();
    REQUIRE(stack.top());
    CHECK(stack.top()->accessibleName == "Could not import");
    stack.close(s.host.session()->context());
    std::ofstream(file) << "  one.example \n# ignored\n\n two.example\n";
    s.click("batchImport");
    s.click("batchStart");
    auto run = s.request("run");
    CHECK(run.params.at("targets") == Array({"one.example", "two.example"}));
    s.batch.importTargets();
    CHECK(pickerCalls == 2);
    s.stream(run, 0, item("one.example"), 1);
    s.click("batchCancel");
    CHECK(getString(s.request("cancel").params, "request_id") == run.id);
    s.reply(run, {{"canceled", true}});
    CHECK(s.status() == "Batch canceled.");
    CHECK(s.cell(0, Model::StateColumn) == "Complete");
    CHECK(s.cell(1, Model::StateColumn) == "Canceled");

    auto failed = s.start("failed.example");
    s.click("batchCancel");
    CHECK(getString(s.request("cancel").params, "request_id") == failed.id);
    s.fail(failed, "Run failed while canceling");
    CHECK(s.status() == "Run failed while canceling");

    auto next = s.start("close.example");
    s.host.session()->window().injectEvent(nuski::window::CloseEvent{});
    CHECK(getString(s.request("cancel").params, "request_id") == next.id);
    CHECK(!s.host.session());
    CHECK(SettingsStore().getValue("batch/geometry") == Value(Array{1050, 720}));
    SettingsStore settings;
    settings.setValue("batch/geometry", Array{1160, 800});
    REQUIRE(settings.flush());
    BatchWindowHost restored(s.loop, &s.engine, {}, {}, true);
    CHECK(restored.session()->window().logicalWidth() == 1160);
    CHECK(restored.session()->window().logicalHeight() == 800);
}

TEST_CASE("protocol 5 gates privacy and export errors leave files intact")
{
    Scene s("5");
    auto& privacy = s.get<CheckBox>("batchPrivacyRedact");
    CHECK(!privacy.states.enabled);
    auto run = s.start("host.example");
    s.finish(run, {item("host.example", "offline")});
    privacy.setChecked(true);
    std::ofstream(s.settings.dir() / "test.ndjson") << "original";
    auto save = s.save("test.ndjson");
    CHECK(getString(save.params, "format") == "ndjson");
    CHECK(!save.params.contains("privacy_redact"));
    s.fail(save, "Export failed");
    CHECK(s.read("test.ndjson") == "original");
    auto& stack = s.host.session()->root();
    REQUIRE(stack.top());
    CHECK(stack.top()->accessibleName == "Could not export");
    stack.close(s.host.session()->context());
    s.reply(s.save("missing/test.json"), {{"content", "new"}});
    REQUIRE(stack.top());
    CHECK(stack.top()->accessibleName == "Could not export");
    s.engine.request("deliver", {{"method", "item"}, {"params", Array{}}});
    REQUIRE(WhodisTest::waitUntil(s.loop, [&] { return !s.engine.isReady(); }, 3000));
    CHECK(!s.get<Button>("batchStart").states.enabled);
    CHECK(!s.get<Button>("batchRetry").states.enabled);
    CHECK(!s.get<Button>("batchExport").states.enabled);
}
} // namespace

int main(int, char** argv)
{
    if (auto* version = std::getenv("WHODIS_BATCH_TEST_ENGINE"))
        return fakeEngine(std::atoi(version));
    selfPath = std::filesystem::absolute(argv[0]);
    return WhodisTest::runAllTests();
}
