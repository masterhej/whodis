#include "ResultWidget.h"

#include "ExternalLinks.h"
#include "TestSupport.h"

#include <cmath>

#include <nuski/agent/agent_bridge.h>
#include <nuski/ui/desktop_controls.h>

using namespace nuski::ui;
using namespace nuski::window;
using namespace JsonUtil;

namespace {
using Strings = std::vector<std::string>;

Object json(std::string_view text)
{
    auto parsed = parseObject(text);
    REQUIRE(parsed);
    return *parsed;
}

struct Scene {
    WhodisTest::TempSettingsGuard settings;
    nuski::HeadlessEventLoop loop;
    std::unique_ptr<WindowSession> session = WindowSession::createHeadless(loop);
    OverlayStack& root = session->root();
    UiContext& ctx = session->context();
    ResultWidget& result = root.emplace<ResultWidget>();

    template<class T>
    T& get(std::string_view id)
    {
        auto* widget = dynamic_cast<T*>(result.find(id));
        REQUIRE(widget);
        return *widget;
    }

    DataGridView& grid(std::string_view id) { return get<DataGridView>(id); }

    void draw()
    {
        nuski::gfx::DrawList frame;
        ctx.RenderFrame(root, frame, 1100, 780);
    }

    void show(std::string_view name)
    {
        const auto names = result.visibleTabNames();
        const auto it = std::ranges::find(names, name);
        REQUIRE(it != names.end());
        get<ClosableTabBar>("resultTabs").select(it - names.begin());
        draw();
        CHECK(result.activeTabName() == name);
    }

    void click(float x, float y, MouseButton button = MouseButton::Left)
    {
        ctx.dispatch(root, PointerButtonEvent{x, y, button, true});
        ctx.dispatch(root, PointerButtonEvent{x, y, button, false});
    }

    void selectAll(WrappedTextView& view)
    {
        ctx.focus(&view);
        KeyEvent key;
        key.pressed = true;
        key.key = Key::A;
        key.mods = ModCtrl;
        REQUIRE(view.onKey(key, ctx));
    }
};

std::size_t indexOf(const DataGridView& grid, std::string_view label)
{
    for (std::size_t i = 0; i < grid.rowCount(); ++i)
        if (grid.row(i).cells.at(0).text == label)
            return i;
    throw WhodisTest::TestFailure("Missing row " + std::string(label));
}

bool includes(const DataGridView& grid, std::string_view text)
{
    for (std::size_t i = 0; i < grid.rowCount(); ++i)
        for (const auto& cell : grid.row(i).cells)
            if (cell.text.find(text) != std::string::npos)
                return true;
    return false;
}

Object investigation()
{
    return json(R"({
        "input":"example.com",
        "report":{
          "subject":{"canonical":"example.com"},
          "registration":{"object":{"name":"example.com","entities":[{"handle":"REG-123"}]}},
          "investigation":{
            "components":[
              {"category":"web_application","name":"WordPress","version":"6.8","role":"CMS",
               "confidence":"high","basis":["asset_path","meta"],"evidence_total":3,
               "evidence":[{"source":"http","subject":"example.com","field":"path","value":"WordPress asset paths"}]},
              {"category":"framework","name":"wordpress","confidence":"medium"},
              {"category":"framework","name":"Hidden","confidence":"low"},
              {"category":"analytics","name":"Analytics","confidence":"high"}],
            "homepage":{"status":200,"markup_analyzed":true,"decoded_bytes":4096,"http_version":"HTTP/2",
                        "assets":{"scripts":4,"images":3},"security":{"https":true,"hsts":true}},
            "networks":[{"address":"192.0.2.1","provider":"Provider","operator":"Network","origin_asn":64500,
                         "links":[{"type":"ip","value":"192.0.2.1","url":"https://example.org/info"},
                                  {"type":"ip","value":"2001:db8::1","url":"https://example.org/v6"}]}],
            "warnings":["Limited coverage"],
            "links":[{"label":"BuiltWith","type":"domain","value":"example.com","url":"https://builtwith.com/example.com"},
                     {"url":"http://example.org/insecure"},{"url":"https://user@example.org/unsafe"}],
            "related":[{"hostname":"neighbor.example","address":"192.0.2.2","provider":"ct","source":"ct","asn":64500}],
            "related_total":3,
            "findings":[{"id":"web.http","title":"Homepage response","severity":"info","summary":"OK"}]
          },
          "dns":{"mode":"compare","trace":[{"zone":"example.com"}],
                 "inventory":{"records":[{"type":"A","name":"example.com","value":"192.0.2.1","ttl":300}]}},
          "diagnosis":{"http":[{"url":"https://example.com","status":200}]},
          "errors":[{"operation":"inspect","kind":"timeout","message":"Timed out"}]
        },
        "raw_sources":[{"protocol":"rdap","endpoint":"example.org","content":"response"}]
    })");
}

struct LaunchRecorder {
    Strings opened;
    LaunchRecorder()
    {
        ExternalLinks::setLauncherHookForTesting([this](std::string_view url) {
            opened.emplace_back(url);
            return true;
        });
    }
    ~LaunchRecorder() { ExternalLinks::setLauncherHookForTesting({}); }
};
} // namespace

TEST_CASE("Legacy results support extended selection, raw refresh and clearing")
{
    Scene s;
    auto& result = s.result;
    s.draw();
    CHECK(result.visibleTabNames().empty());
    CHECK(s.get<Label>("emptyResult").accessibleName == "Enter a domain, IP address, ASN, or URL to begin.");
    int changes = 0;
    auto connection = result.selectionAvailabilityChanged.connect([&] { ++changes; });
    result.setItem(json(R"({"input":"example.com","result":{"query":{"canonical":"example.com"},
        "dns":{"records":[{"type":"A","name":"example.com","ttl":300,"value":"192.0.2.1"}]}}})"));
    CHECK(result.currentTarget() == "example.com");
    CHECK(result.activeTabName() == "Overview");
    CHECK(result.visibleTabNames() == Strings({"Overview", "DNS"}));
    CHECK(result.dnsRowCount() == 1);
    CHECK(json(result.fullResultText()).contains("query"));
    result.showDNSTab();
    s.draw();
    CHECK(result.activeTabName() == "DNS");
    auto& dns = s.grid("dnsTable");
    dns.selectCell(0, 0);
    dns.selectCell(0, 3, ModShift);
    CHECK(changes >= 2);
    CHECK(result.hasSelection());
    CHECK(result.selectionText() == "A\texample.com\t300\t192.0.2.1");
    auto menu = result.contextMenuItems(dns, 0, 1);
    REQUIRE(!menu.empty());
    CHECK(menu.back().label == "Copy Selection");
    menu.back().trigger();
    CHECK(s.ctx.paste() == result.selectionText());
    result.setRawSources({Object{{"protocol","rdap"},{"endpoint","registry"},{"content","one"}},
                          Object{{"content","two\nlines"}}});
    CHECK(result.activeTabName() == "DNS");
    s.show("Raw");
    auto& combo = s.get<DynamicComboBox>("rawSource");
    CHECK(combo.currentText() == "RDAP — registry");
    CHECK(result.hasRawSource());
    CHECK(result.currentRawSource() == "one");
    combo.select(1);
    s.selectAll(s.get<WrappedTextView>("rawText"));
    CHECK(result.selectionText() == "two\nlines");
    result.setRawSources({});
    CHECK(!result.hasRawSource());
    CHECK(result.activeTabName() == "DNS");
    result.clearResult();
    CHECK(!result.hasSelection());
    CHECK(result.activeTabName().empty());
    CHECK(result.dnsRowCount() == 0);
}

TEST_CASE("Schema v5 diagnosis orders services, prefers errors then findings then DNS")
{
    Scene s;
    auto report = json(R"({"schema_version":5,"operation":"diagnose","diagnosis":{
      "domain":"example.org","dns":{"inventory":{"records":[{"name":"example.org","type":"A","ttl":10}]}},
      "delegation":{"trace":[{"zone":"org","rcode":"NOERROR"}]},
      "policies":{"mta_sts":"STSv1"},"spf":{},"remote_probes":[{"location":"Paris"}],
      "reachability":[{"reachable":true}],"http":[{"status":200}],"tls":[{"verified":true}],
      "mail":[{}],"services":[{"source":"SRV","port":443,"target":"example.org"}],"path":[{"hop":1}]},
      "findings":[{"title":"DNS"}],"errors":[{"message":"failure"}]})");
    s.result.setReportItem({{"report", report}});
    CHECK(s.result.visibleTabNames() == Strings({"Overview","DNS","Delegation","Services","Findings","Errors"}));
    CHECK(s.result.activeTabName() == "Errors");
    CHECK(includes(s.grid("errorsTable"), "failure"));
    CHECK(includes(s.grid("overviewTree"), "Operation"));
    const auto& services = s.grid("servicesTable");
    const Strings categories{"MTA-STS","SPF","Globalping","Network","HTTP","TLS","SMTP","SRV","Path hop 1"};
    REQUIRE(services.rowCount() == categories.size());
    for (std::size_t i = 0; i < categories.size(); ++i)
        CHECK(services.row(i).cells[0].text == categories[i]);
    CHECK(includes(services, "example.org:443"));
    CHECK(includes(s.grid("delegationTable"), "NOERROR"));
    report.erase("errors");
    s.result.setReportItem({{"report", report}});
    CHECK(s.result.activeTabName() == "Findings");
    report.erase("findings");
    s.result.setReportItem({{"report", report}});
    CHECK(s.result.activeTabName() == "DNS");
    report["registration"] = Object{{"object", Object{}}};
    s.result.setReportItem({{"report", report}});
    CHECK(s.result.activeTabName() == "Overview");
}

TEST_CASE("Investigation shows all sections, filtered overview and selectable stack details")
{
    Scene s;
    s.result.setReportItem(investigation());
    CHECK(s.result.visibleTabNames() == Strings({"Overview","Stack","Research","Related","DNS","Compare",
        "Delegation","Services","Findings","Errors","Contacts","Raw"}));
    CHECK(s.result.activeTabName() == "Overview");
    const auto& overview = s.grid("overviewTree");
    const auto tech = indexOf(overview, "Technology & infrastructure");
    CHECK(overview.row(tech).children.size() == 2);
    CHECK(overview.row(tech + 1).cells[0].text == "Web platform");
    CHECK(overview.row(tech + 1).cells[1].text == "WordPress");
    CHECK(overview.row(tech + 2).cells[0].text == "Analytics / security");
    CHECK(overview.row(tech + 3).cells[0].text == "Homepage observations");
    CHECK(includes(overview, "4 scripts"));
    CHECK(includes(overview, "1 of 6 observed"));
    s.show("Stack");
    auto& stack = s.grid("stackTree");
    CHECK(!stack.row(0).selectable && stack.row(0).cells[0].bold);
    CHECK(stack.currentRow() == 1);
    auto& title = s.get<WrappedTextView>("stackDetailTitle");
    auto& summary = s.get<WrappedTextView>("stackDetailSummary");
    CHECK(title.text() == "WordPress 6.8");
    CHECK(summary.text().find("Basis: asset_path, meta") != std::string::npos);
    CHECK(summary.text().find("Showing 1 of 3 evidence signals.") != std::string::npos);
    auto& evidence = s.grid("stackEvidenceTable");
    REQUIRE(evidence.visible && evidence.rowCount() == 1);
    evidence.selectCell(0, 3);
    CHECK(s.result.selectionText() == "WordPress asset paths");
    s.ctx.focus(&title);
    CHECK(s.result.hasSelection());
    CHECK(s.result.selectionText() == title.text());
    s.ctx.focus(&stack);
    stack.selectCell(1, 1);
    stack.selectCell(1, 2, ModShift);
    CHECK(s.result.selectionText() == "WordPress 6.8\tCMS");
    stack.selectCell(indexOf(stack, "Network attribution") + 1, 0);
    CHECK(title.text() == "192.0.2.1 — Provider");
    CHECK(includes(evidence, "Origin ASN"));
    const auto notes = indexOf(stack, "Notes");
    CHECK(!stack.row(notes).expanded);
    stack.setExpanded(notes, true);
    stack.selectCell(notes + 1, 1);
    CHECK(!evidence.visible && summary.text() == "Limited coverage");
    CHECK(includes(s.grid("findingsTable"), "Homepage response"));
}

TEST_CASE("Research filters insecure links, opens only on request and captures related host by value")
{
    Scene s;
    LaunchRecorder recorder;
    s.result.setInvestigationLinkProviders({Object{{"label","BuiltWith"},{"purpose","Technology profile"}}});
    s.result.setReportItem(investigation());
    s.show("Research");
    auto& tree = s.grid("researchTree");
    REQUIRE(tree.rowCount() == 6);
    CHECK(!tree.row(0).selectable);
    CHECK(tree.row(0).cells[0].text == "Domain — example.com");
    CHECK(tree.row(1).cells[1].tooltip.find("Technology profile") != std::string::npos);
    CHECK(tree.row(2).cells[0].text == "IPv4 — 192.0.2.1");
    CHECK(tree.row(4).cells[0].text == "IPv6 — 2001:db8::1");
    auto& open = s.get<Button>("openResearchButton");
    auto& copy = s.get<Button>("copyResearchButton");
    CHECK(!open.states.enabled && !copy.states.enabled);
    tree.selectCell(1, 0);
    tree.selectCell(1, 1, ModShift);
    CHECK(s.result.selectionText() == "BuiltWith\tTechnology profile");
    CHECK(open.states.enabled && copy.states.enabled);
    CHECK(recorder.opened.empty());
    const std::string url = "https://builtwith.com/example.com";
    copy.clicked.emit();
    CHECK(s.ctx.paste() == url);
    open.clicked.emit();
    tree.cellActivated.emit(1, 0);
    auto links = s.result.contextMenuItems(tree, 1, 0);
    REQUIRE(links.size() >= 2);
    CHECK(links[0].label == "Open in Browser");
    CHECK(links[1].label == "Copy Link");
    links[0].trigger();
    s.ctx.copy("");
    links[1].trigger();
    CHECK(s.ctx.paste() == url);
    CHECK(recorder.opened == Strings({url, url, url}));
    tree.clearSelection();
    CHECK(!open.states.enabled && !copy.states.enabled);
    s.show("Related");
    CHECK(s.result.relatedRowCount() == 1);
    auto& related = s.grid("relatedTable");
    CHECK(related.row(0).cells[6].text == "ct");
    std::string target;
    auto connection = s.result.investigateRequested.connect([&](const auto& host) { target = host; });
    auto menu = s.result.contextMenuItems(related, 0, 1);
    REQUIRE(!menu.empty());
    CHECK(menu[0].label == "Investigate neighbor.example");
    s.result.clearResult();
    menu[0].trigger();
    CHECK(target == "neighbor.example");
}

TEST_CASE("Grid widths and vertical splitter ratio survive a new result view")
{
    WhodisTest::TempSettingsGuard settings;
    {
        ResultWidget result;
        auto* dns = dynamic_cast<DataGridView*>(result.find("dnsTable"));
        auto* splitter = dynamic_cast<Splitter*>(result.find("stackSplitter"));
        REQUIRE(dns && splitter);
        CHECK(dns->columns()[3].weight == 6);
        dns->setColumnWidth(3, 137);
        CHECK(splitter->direction == Direction::Column);
        CHECK(splitter->ratio() == 0.625f);
        splitter->setRatio(0.54f);
    }
    ResultWidget restored;
    auto* dns = dynamic_cast<DataGridView*>(restored.find("dnsTable"));
    auto* splitter = dynamic_cast<Splitter*>(restored.find("stackSplitter"));
    REQUIRE(dns && splitter);
    CHECK(dns->columns()[3].width == 137);
    CHECK(std::abs(splitter->ratio() - 0.54f) < 0.001f);
}

TEST_CASE("Consolidated timeline, collapsed notices and numeric TTL sorting")
{
    Scene s;
    s.result.setItem(json(R"({"result":{"object":{
      "events":[{"action":"registration","date":"2026-02-21T05:13:38Z"},
                {"action":"Registration","date":"2026-02-21T05:13:38+00:00"},
                {"action":"transfer","date":"2026-02-21T05:13:38.123400Z"},
                {"action":"transfer","date":"2026-02-21T05:13:38.123499Z"}],
      "nameservers":["ns.example.org"],"notices":[{"title":"Notice","description":["Terms"]}]},
      "dns":{"records":[{"type":"A","name":"example.org","value":"192.0.2.1","ttl":154},
                        {"type":"a","name":"EXAMPLE.ORG.","value":"192.0.2.1","ttl":155},
                        {"type":"A","name":"example.org","value":"192.0.2.2","ttl":20}]}}})"));
    auto& overview = s.grid("overviewTree");
    CHECK(overview.row(indexOf(overview, "Timeline")).children.size() == 2);
    CHECK(includes(overview, ".123499Z"));
    CHECK(includes(overview, "ns.example.org"));
    const auto notices = indexOf(overview, "Notices (1)");
    CHECK(!overview.row(notices).expanded);
    overview.setExpanded(notices, true);
    overview.setExpanded(notices + 1, true);
    CHECK(includes(overview, "Terms"));
    auto& dns = s.grid("dnsTable");
    REQUIRE(dns.rowCount() == 2);
    CHECK(dns.row(0).cells[2].sortInt == 155);
    dns.sortByColumn(2, SortOrder::Ascending);
    CHECK(dns.row(0).cells[2].text == "20");
}

TEST_CASE("Compare counts distinct successful resolvers per query and keeps unmatched differences")
{
    Scene s;
    auto dns = json(R"({"mode":"compare","messages":[
        {"resolver":"local","name":"example.org","type":"A"},
        {"resolver":"remote","name":"example.org","type":"A"},
        {"resolver":"local","name":"example.org","type":"AAAA"},
        {"resolver":"remote","name":"example.org","type":"AAAA","error":"Timeout"}]})");
    const auto load = [&] { s.result.setReportItem({{"report", Object{{"dns", dns}}}}); };
    load();
    auto& compare = s.grid("compareTable");
    REQUIRE(compare.rowCount() == 4);
    CHECK(compare.row(0).cells[2].text == "Agrees");
    CHECK(compare.row(1).cells[2].text == "Agrees");
    CHECK(compare.row(2).cells[2].text == "Single response");
    CHECK(compare.row(3).cells[2].text == "Failed");
    dns["differences"] = Array{Object{{"resolver","remote"},{"name","example.org"},{"type","A"}},
                               Object{{"resolver","missing"}}};
    dns["consensus_groups"] = Array{Object{{"selected",true},{"answers",Array{"192.0.2.1"}}}};
    dns["consensus_split"] = false;
    load();
    REQUIRE(compare.rowCount() == 7);
    CHECK(compare.row(1).cells[2].text == "Different");
    CHECK(compare.row(4).cells[1].text == "missing");
    CHECK(includes(compare, "Selected consensus"));
    CHECK(includes(compare, "United"));
    dns = Object{{"mode","compare"}};
    load();
    REQUIRE(compare.rowCount() == 1);
    CHECK(compare.row(0).cells[2].text == "No comparable responses");
}

TEST_CASE("Schema v6 renders structured fields and routes clicks to the first available evidence section")
{
    Scene s;
    s.result.setReportItem(json(R"({"report":{
        "schema_version":6,
        "registration":{"object":{"registrar_iana_id":"6789","redactions":[{"name":"contact hidden"}],
          "secure_dns":{"ds_data":[{"digest":"abc123"}]},
          "entities":[{"handle":"REG","entities":[{"email":"abuse@example.org"}]},{"handle":"SECOND"}]}},
        "dns":{"consensus_split":true,"consensus_groups":[{"resolvers":["local"],"answers":["a.example"]}]},
        "diagnosis":{"policies":{"mta_sts":["STSv1"]},"null_mx":true,"spf":{"lookups":11},"dmarc":{"p":"reject"},
          "tlsa":[{"matched":true}],"remote_probes":[{"location":"Paris"}],
          "tls":[{"subject":"CN=test","issuer":"Issuer CA","not_after":"2031","ocsp_stapled":false,
                  "sct_count":0,"error":"bad chain","dns_names":["san.example"]}],
          "http":[{"hsts_max_age":123,"http3":true}]},
        "investigation":{"security_txt":{"contact":["mailto:security@example.org"]},
          "networks":[{"address":"192.0.2.1","fcrdns":"confirmed","cloud_service":"edge","cloud_region":"west",
                       "cloud_prefix":"192.0.2.0/24","origin_asn":"AS64500","rpki_status":"valid"}]},
        "findings":[{"id":"delegation.web.tls","title":"Certificate","evidence":{"reason":"untrusted"}}]
    }})"));
    for (auto text : {"6789","abc123","contact hidden"})
        CHECK(includes(s.grid("overviewTree"), text));
    CHECK(s.grid("contactsTable").row(1).cells[2].text == "SECOND");
    CHECK(s.grid("contactsTable").row(2).cells[3].text == "abuse@example.org");
    CHECK(includes(s.grid("compareTable"), "Split"));
    CHECK(includes(s.grid("compareTable"), "a.example"));
    for (auto text : {"SPF","DMARC","STSv1","Null MX","TLSA","Paris","CN=test","Issuer CA","2031",
                      "OCSP","SCT","bad chain","san.example","HSTS","Alt-Svc"})
        CHECK(includes(s.grid("servicesTable"), text));
    for (auto text : {"FCrDNS","confirmed","edge","west","192.0.2.0/24","AS64500","valid"})
        CHECK(includes(s.grid("stackEvidenceTable"), text));
    CHECK(includes(s.grid("researchTree"), "mailto:security"));
    auto& evidence = s.get<WrappedTextView>("findingEvidence");
    s.show("Findings");
    CHECK(!evidence.visible);
    auto& findings = s.grid("findingsTable");
    s.click(findings.bounds.x + 20, findings.bounds.y + DataGridView::headerHeight + 10);
    s.draw();
    CHECK(s.result.activeTabName() == "Services");
    CHECK(evidence.visible && evidence.bounds.height <= 130);
    CHECK(evidence.text().find("untrusted") != std::string::npos);
    s.selectAll(evidence);
    CHECK(s.result.selectionText() == evidence.text());
    s.show("Findings");
    CHECK(!evidence.visible);
    findings.cellActivated.emit(0, 1);
    CHECK(evidence.visible);
    s.result.clearResult();
    CHECK(!evidence.visible && evidence.text().empty());
}

TEST_CASE("DNSSEC hygiene and delegation health exclude nested findings and route separately")
{
    Scene s;
    s.result.setReportItem(json(R"({"report":{"dns":{
        "dnssec_hygiene":{"weak_algorithms":["RSASHA1"],"max_nsec3_iterations":42,
            "findings":[{"id":"dnssec.weak_algorithm","title":"Weak DNSSEC algorithm"}]},
        "delegation_health":{"zone":"example.org","child_ns":["ns.example.org"],"lame_servers":["bad.example.org"],
            "addresses":{"ns.example.org":["192.0.2.1"]},"ipv6_available":false,
            "findings":[{"id":"delegation.lame","title":"Lame server"}]}
    }}})"));
    CHECK(s.result.visibleTabNames() == Strings({"Overview","Delegation","Findings"}));
    auto& overview = s.grid("overviewTree");
    CHECK(includes(overview, "DNSSEC hygiene"));
    CHECK(includes(overview, "RSASHA1"));
    CHECK(!includes(overview, "Findings"));
    auto& delegation = s.grid("delegationTable");
    REQUIRE(delegation.rowCount() == 1);
    const auto& cells = delegation.row(0).cells;
    CHECK(cells[0].text == "Health");
    CHECK(cells[1].text == "example.org");
    CHECK(cells[2].text == "bad.example.org");
    CHECK(cells[3].text == "IPv6 available = false");
    CHECK(cells[4].text == "ns.example.org");
    CHECK(cells[5].text.find("192.0.2.1") != std::string::npos);
    auto& findings = s.grid("findingsTable");
    REQUIRE(findings.rowCount() == 2);
    findings.cellActivated.emit(0, 1);
    CHECK(s.result.activeTabName() == "Overview");
    findings.cellActivated.emit(1, 1);
    CHECK(s.result.activeTabName() == "Delegation");
}

TEST_CASE("Grid menus preserve pivot operation order, handle and ASN overrides, and bound grouped targets")
{
    Scene s;
    s.result.setReportItem(investigation());
    Strings targets, operations;
    auto connection = s.result.pivotRequested.connect([&](const auto& target, const auto& operation) {
        targets.push_back(target);
        operations.push_back(operation);
    });
    auto direct = s.result.contextMenuItems(s.grid("dnsTable"), 0, 3);
    REQUIRE(direct.size() == 7);
    for (std::size_t i = 0; i < 5; ++i)
        direct[i].trigger();
    CHECK(targets == Strings(5, "192.0.2.1"));
    CHECK(operations == Strings({"registration","inspect","diagnose","investigate","dns.query"}));
    CHECK(direct[5].label.empty() && direct.back().label == "Copy");
    auto contacts = s.result.contextMenuItems(s.grid("contactsTable"), 0, 2);
    contacts.at(0).trigger();
    CHECK(targets.back() == "REG-123");
    auto related = s.result.contextMenuItems(s.grid("relatedTable"), 0, 7);
    related.at(1).trigger();
    CHECK(targets.back() == "AS64500");
    std::string many = "host.example host.example mail.example.";
    for (int i = 0; i < 20; ++i)
        many += " 192.0.2." + std::to_string(i);
    s.result.setItem({{"result",Object{{"dns",Object{{"records",Array{Object{{"type","TXT"},{"value",many}}}}}}}}});
    s.show("DNS");
    auto& grid = s.grid("dnsTable");
    auto menu = s.result.contextMenuItems(grid, 0, 3);
    REQUIRE(menu.at(0).label == "Pivot…");
    const auto& choices = menu[0].children;
    REQUIRE(choices.size() == 12);
    CHECK(choices[0].label == "host.example");
    CHECK(choices[1].label == "mail.example");
    CHECK(choices[2].label == "192.0.2.0");
    REQUIRE(choices[1].children.size() == 5);
    choices[1].children[0].trigger();
    CHECK(targets.back() == "mail.example");
    const auto choose = [&](std::size_t index) {
        s.draw();
        auto* popup = dynamic_cast<PopupMenu*>(s.root.top());
        REQUIRE(popup);
        popup->highlight(index);
        KeyEvent enter;
        enter.pressed = true;
        enter.key = Key::Return;
        REQUIRE(popup->onKey(enter, s.ctx));
    };
    s.click(grid.bounds.right() - 50, grid.bounds.y + DataGridView::headerHeight + 10, MouseButton::Right);
    choose(0);
    choose(2);
    choose(4);
    CHECK(targets.back() == "192.0.2.0");
    CHECK(operations.back() == "dns.query");
}

TEST_CASE("Finding routes respect priority, evidence references and the overview fallback")
{
    Scene s;
    auto item = investigation();
    auto& report = ensureObject(item, "report");
    const std::pair<const char*, const char*> routes[] = {
        {"glue consensus", "Delegation"}, {"consensus research", "Compare"},
        {"security.txt related", "Research"}, {"ct.history rpki", "Related"},
        {"fcrdns abuse", "Stack"}, {"abuse mail", "Contacts"}, {"spf dnssec.key", "Services"},
        {"dnssec.key dns", "Overview"}, {"caa network", "DNS"}, {"network", "Stack"},
        {"unclassified", "Overview"}
    };
    Array findings;
    for (const auto& route : routes)
        findings.emplace_back(Object{{"title","Check"},{"evidence_refs",Array{route.first}}});
    report["findings"] = findings;
    s.result.setReportItem(item);
    auto& grid = s.grid("findingsTable");
    for (std::size_t i = 0; i < std::size(routes); ++i) {
        grid.cellActivated.emit(i, 0);
        CHECK(s.result.activeTabName() == routes[i].second);
    }
}

TEST_CASE("Populated investigation passes passive audit")
{
    Scene s;
    s.result.setReportItem(investigation());
    nuski::agent::AgentBridge bridge(s.root, s.ctx, 1100, 780);
    REQUIRE(bridge.settle());
    REQUIRE(bridge.hasCoherentPixels());
    const auto report = bridge.auditPassive();
    for (const auto& issue : report.violations)
        std::cerr << issue.semanticId << " " << issue.audit << " " << issue.message << '\n';
    CHECK(!report.incomplete);
    CHECK(report.passed);
    CHECK(report.violations.empty());
}

WHODIS_TEST_MAIN()
