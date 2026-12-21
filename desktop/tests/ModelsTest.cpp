#include "BatchTableModel.h"
#include "ReportFormat.h"
#include "TestSupport.h"

#include <array>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace ReportView;
using Model = BatchTableModel;
using Strings = std::vector<std::string>;

JsonObject parseReport(std::string_view text)
{
    auto result = JsonUtil::parseObject(text);
    REQUIRE(result.has_value());
    return std::move(*result);
}

TEST_CASE("Labels and recursive report details preserve field order and scalar spelling")
{
    const std::pair<std::string_view, std::string_view> overrides[]{
        {"dns_names", "SANs"}, {"not_after", "NotAfter"}, {"not_before", "NotBefore"},
        {"ocsp_stapled", "OCSP stapled"}, {"sct_count", "SCT count"}, {"http3", "Alt-Svc HTTP/3"},
        {"hsts_max_age", "HSTS max age"}, {"hsts_include_subdomains", "HSTS includeSubDomains"},
        {"hsts_preload", "HSTS preload"}, {"alt_svc", "Alt-Svc"}, {"starttls", "STARTTLS"},
        {"mta_sts", "MTA-STS"}, {"mta_sts_policy", "MTA-STS policy"}, {"null_mx", "Null MX"},
        {"spf", "SPF"}, {"dmarc", "DMARC"}, {"tlsa", "TLSA"}, {"tls_rpt", "TLS-RPT"},
        {"fcrdns", "FCrDNS"}, {"origin_asn", "Origin ASN"}, {"rpki_status", "RPKI status"},
        {"ipv6_available", "IPv6 available"}, {"parent_ns", "Parent NS"}, {"soa_serials", "SOA serials"},
        {"tcp_failures", "TCP failures"}, {"weak_ds_digests", "Weak DS digests"}, {"cds_consistency", "CDS consistency"},
        {"max_nsec3_iterations", "Max NSEC3 iterations"}, {"excessive_nsec3_iterations", "Excessive NSEC3 iterations"},
        {"ds_data", "DS data"}, {"key_data", "DNSKEY data"}, {"alpn", "ALPN"}
    };
    for (const auto& [key, expected] : overrides)
        CHECK(fieldLabel(key) == expected);
    CHECK(fieldLabel("").empty());
    CHECK(fieldLabel("registrar_iana_id") == "Registrar iana id");
    CHECK(fieldLabel("école_test") == "École test");
    CHECK(details(JsonObject{{"spf", true}, {"alpn", JsonArray{"h2", "h3"}}}) == "ALPN = h2, h3\nSPF = true");
    CHECK(details(JsonArray{JsonObject{{"a", 42}}, JsonObject{{"b", 3.25}}}) == "A = 42\n—\nB = 3.25");
    CHECK(details(JsonArray{1.0, false, nullptr, "end"}) == "1, false, , end");
    CHECK(details(JsonValue{}).empty());
    CHECK(joined(JsonArray{"one", 2, "", "three"}) == "one, three");
    CHECK(byteCount(1023) == "1023 B");
    CHECK(byteCount(1024) == "1.0 KiB");
    CHECK(byteCount(1536) == "1.5 KiB");
    CHECK(byteCount(4294967296LL) == "4096.0 MiB");
    CHECK(technologyGroupKey({{"traits", JsonArray{"Caching", "WordPress themes"}}}) == "themes");
    CHECK(technologyGroupKey({{"traits", JsonArray{"ecommerce", "Form builders"}}}) == "commerce");
    CHECK(technologyGroupKey({{"traits", JsonArray{"PERFORMANCE"}}}) == "optimization");
    CHECK(technologyGroupKey({{"traits", JsonArray{"Page builders"}}}) == "extensions");
    CHECK(technologyGroupKey({{"category", " Web_Server "}}) == "web_server");
    CHECK(technologyGroupLabel("extensions") == "Plugins and forms");
    CHECK(comparisonDetails({{"transport", "tcp"}, {"duration_ns", 1500000}}) == "TCP · 1.5 ms");
    CHECK(differenceDetails({{"missing", JsonArray{"a", "b"}}, {"extra", "c"}}) == "Missing: a, b · Extra: c");
    CHECK(findingEvidence({{"title", "Note"}, {"summary", "Explanation"}}) == "Evidence — Note\nExplanation");
}

TEST_CASE("DNS cell pivots and full report cell pivots")
{
    const std::pair<std::string_view, std::string> records[]{
        {"192.0.2.4", "192.0.2.4"}, {"2001:db8::4", "2001:db8::4"},
        {"10 mail.example.", "mail.example"}, {"ns.example.", "ns.example"},
        {"v=spf1 include:_spf.example -all", "_spf.example"},
        {"ip4:192.0.2.0/24", "192.0.2.0"}, {"ip6:2001:db8::/32", "2001:db8::"},
        {"redirect=policy.example", "policy.example"}, {"mailto:abuse@example.org", "example.org"},
        {"dns.example:853", "dns.example"}, {"dns.example:bad dns.example:123456", ""},
        {"security.txt e.g. v1.2.3 host.a_b web.tls dns.inventory", ""}
    };
    for (const auto& [cell, target] : records)
        CHECK(pivotTargets(cell) == (target.empty() ? Strings{} : Strings{target}));
    CHECK(pivotTargets(" 64500 ", false, true) == Strings{"AS64500"});
    CHECK(pivotTargets(" REG-123 ", true) == Strings{"REG-123"});
    CHECK(pivotTargets("SANs = *.san.example") == Strings{"san.example"});
    CHECK(pivotTargets("A B", true) == Strings{"A B"});
    CHECK(pivotTargets("0", false, true).empty());
    CHECK(pivotTargets("4294967296", false, true).empty());
    CHECK(pivotTargets("as64500 AS64500") == Strings{"as64500"});
}

TEST_CASE("IP literals require strict decimal octets in IPv4 and dotted IPv6 tails")
{
    for (auto good : {"0.0.0.0", "255.255.255.255", "192.0.2.4", "::", "::ffff:192.0.2.1"}) {
        CHECK(isIpAddress(good));
        CHECK(isPivotTarget(good));
    }
    for (auto bad : {"01.2.3.4", "192.00.2.4", "192.0.2.01", "256.0.0.1", "1.2.3.1000", "1.2.3", "1.2.3.4.5",
                     "1.2.3.", "1..2.3", "+1.2.3.4", "1.2.3.4x", "::ffff:192.00.2.4", "1:2:3:4:5:6:7",
                     "1::2::3", "fffff::1", "a:1"}) {
        CHECK(!isIpAddress(bad));
        CHECK(!isPivotTarget(bad));
    }
    CHECK(!isIpAddress(std::string_view("::1\0x", 5)));
}

TEST_CASE("Unicode, metadata exclusions and bounded deduplication")
{
    const Strings names{"BÜCHER.example", "例子.测试", "пример.рф", "a.xn--p1ai"};
    CHECK(pivotTargets("BÜCHER.example bücher.EXAMPLE 例子.测试 пример.рф a.xn--p1ai") == names);
    CHECK(pivotTargets("😀.example example.٩٩ x..example -foo.example foo-.example").empty());
    CHECK(pivotTargets("web.security.headers MAIL.DMARC.INVALID CT.history network.rpki.invalid "
                       "registration.available tls.caa.mismatch delegation.lame change.completeness").empty());
    CHECK(pivotTargets("dns.example:65535 ?MX:DNS.example.") == Strings{"dns.example"});
    CHECK(pivotTargets("https://Name.Example:8443/path?q=foo") == Strings{"name.example"});
    CHECK(pivotToken("https://[2001:db8::7]:443/") == "2001:db8::7");
    CHECK(pivotToken("~include:*.foo.example.:12345/16") == "foo.example");
    CHECK(pivotToken("dns:foo.example:12a") == "foo.example:12a");
    CHECK(pivotToken("ip4:192.0.2.1/1234") == "192.0.2.1/1234");
    std::string input = "v=spf1 a:host.example mx:mail.example include:HOST.example";
    for (int i = 0; i < 15; ++i)
        input += " ip4:192.0.2." + std::to_string(i);
    const auto targets = pivotTargets(input);
    REQUIRE(targets.size() == 12);
    CHECK(targets[0] == "host.example");
    CHECK(targets[1] == "mail.example");
    CHECK(targets[2] == "192.0.2.0");
    CHECK(targets.back() == "192.0.2.9");
}

TEST_CASE("Timeline groups semantic actions and compares UTC instants across second and year boundaries")
{
    const auto event = [](std::string action, std::string date) {
        return JsonObject{{"action", action}, {"date", date}};
    };
    const auto rows = consolidatedEvents({
        event("created", "2001-09-09T01:46:40Z"),
        event("Registrar_Registration", "2001-09-09T01:46:39.999999Z"),
        event("Registry-expiry", "2026-12-31T23:59:59.000100Z"),
        event("expires", "2027-01-01T05:29:59.000101+05:30"),
        event("registrar expiration", "2027-01-01T00:00:00+01:00"),
        event("Last.Update", "2026-02-21T05:15:48Z"),
        event("changed", "2026-02-21T05:15:48.000000+00:00"),
        event("last update of RDAP database", "2026-08-11T03:19:33Z"),
        event("RDAP database updated", "2026-08-10T23:20:33-04:00"),
        event("Transfer", "2026-02-21T05:13:38.123400Z"),
        event("transfer", "2026-02-21T05:13:38.123499Z"),
        event("other", " "), event(" ", "2025-01-01"), event(" ", "")
    });
    const std::vector<Event> expected{
        {"registration", "2001-09-09T01:46:39.999999Z"},
        {"expiration", "2027-01-01T05:29:59.000101+05:30"},
        {"last changed", "2026-02-21T05:15:48Z"},
        {"RDAP database updated", "2026-08-10T23:20:33-04:00"},
        {"Transfer", "2026-02-21T05:13:38.123499Z"}, {"other", "unknown"}, {"Event", "2025-01-01"}
    };
    CHECK(rows == expected);
}

TEST_CASE("Timeline prefers parsed dates to missing or non-ISO dates in either order")
{
    const std::string date = "2026-01-01T00:00:00Z";
    for (const auto action : {"registration", "expiration"}) {
        const JsonObject valid{{"action", action}, {"date", date}};
        const std::vector<Event> expected{{action, date}};
        for (const auto fallback : {"", "01-Jan-2026"}) {
            const JsonObject invalid{{"action", action}, {"date", fallback}};
            CHECK(consolidatedEvents({valid, invalid}) == expected);
            CHECK(consolidatedEvents({invalid, valid}) == expected);
        }
    }
}

TEST_CASE("All DNS sources contribute records and collisions preserve position and the highest integral TTL")
{
    const auto dns = parseReport(R"({
        "inventory":{"records":[{"name":"X.Example..","type":"a","value":"1","ttl":1}]},
        "transfer":{"records":[{"name":"x.example","type":" A ","value":"1","ttl":4},
                               {"type":"MX","value":"mail"}]},
        "messages":[{"answer":[{"name":"x.example","type":"A","value":"1","ttl":99.5},{"type":"TXT"}],
                     "authority":[{"name":" x.example. ","type":"A","value":"1","ttl":5},{"type":"NS"}],
                     "additional":[{"type":"AAAA"}]}],
        "remote":[{"answers":[{"name":"x.example","type":"A","value":"1","ttl":8},
                              {"name":"x.example","type":"A","value":"2"}]}]
    })");
    const JsonObject report{{"dns", JsonObject{}}, {"diagnosis", JsonObject{{"dns", dns}}}};
    const auto records = operationRecords(reportDNS(report));
    REQUIRE(records.size() == 6);
    CHECK(records.front() == JsonValue(parseReport(R"({"name":"x.example","type":"A","value":"1","ttl":8})")));
    CHECK(records.back() == JsonValue(parseReport(R"({"name":"x.example","type":"A","value":"2"})")));
    Model model;
    model.setItems({{{"report", report}}});
    CHECK(model.cellText(0, Model::DnsRecordsColumn) == "6");
    CHECK(model.cellTooltip(0, Model::DnsRecordsColumn) == "Record types: A, AAAA, MX, NS, TXT");
}

TEST_CASE("Findings deduplicate structurally in path order across all six sources")
{
    const auto report = parseReport(R"({
        "findings":[{"id":"a"}],
        "diagnosis":{"findings":[{"id":"a"},{"id":"b"}],
                     "delegation":{"delegation_health":{"findings":[{"id":"f"}]}}},
        "investigation":{"findings":[{"id":"c"}]},
        "dns":{"dnssec_hygiene":{"findings":[{"id":"d"}]},
               "delegation_health":{"findings":[{"id":"e"},{"id":"c"}]}}
    })");
    const auto values = findings(report);
    REQUIRE(values.size() == 6);
    for (int i = 0; i < 6; ++i)
        CHECK(values[i] == JsonValue(JsonObject{{"id", std::string(1, 'a' + i)}}));
}

TEST_CASE("Side-by-side comparison uses nine ordered sections, normalized nameservers and exact differences")
{
    const auto left = parseReport(R"({"report":{
        "registration":{"object":{"registrar":"Alpha","dnssec":"signed","nameservers":["NS.Example."],
                                  "events":[{"action":"expiry","date":"2030"},{"action":"expires","date":"2029"}]}},
        "dns":{"inventory":{"records":[{"name":"example","type":"NS","value":"NS.Example."}]},
               "dnssec_hygiene":{"findings":[{"title":"Finding"}]}},
        "diagnosis":{"tls":[{"verified":true,"dns_names":["a.example"],"other":"ignored"}],"spf":"ok"},
        "investigation":{"components":[{"name":"Server","version":"1"}],"networks":[{"origin_asn":64500}]}
    }})");
    const auto right = parseReport(R"({"report":{
        "registration":{"object":{"registrar":"Beta","dnssec":"signed","nameservers":["ns.example"]}},
        "diagnosis":{"spf":"ok"}
    }})");
    const auto rows = compareSections(left, right);
    const std::array<CompareSection, 9> expected{{
        {"Registration", "Registrar = Alpha", "Registrar = Beta", true},
        {"Expiration", "2029\n2030", "—", true},
        {"DNSSEC", "Dnssec = signed", "Dnssec = signed", false},
        {"Nameservers", "ns.example", "ns.example", false},
        {"DNS Records", "example NS ns.example", "—", true},
        {"TLS", "SANs = a.example\nVerified = true", "—", true},
        {"Mail Auth", "SPF = ok", "SPF = ok", false},
        {"Stack / Cloud", "Name = Server\nVersion = 1\nOrigin ASN = 64500", "—", true},
        {"Findings", "Title = Finding", "—", true}
    }};
    REQUIRE(rows.size() == expected.size());
    for (std::size_t i = 0; i < rows.size(); ++i) {
        CHECK(rows[i].label == expected[i].label);
        CHECK(rows[i].left == expected[i].left);
        CHECK(rows[i].right == expected[i].right);
        CHECK(rows[i].different == expected[i].different);
    }
    for (const auto& row : compareSections({}, {}))
        CHECK(row.left == "—" && row.right == "—" && !row.different);
}

TEST_CASE("DNSSEC comparison includes hygiene details and lists findings separately")
{
    const auto item = parseReport(R"({"report":{"dns":{"dnssec_hygiene":{
        "weak_ds_digests":["SHA-1"],"max_nsec3_iterations":12,
        "findings":[{"title":"Weak digest"}]
    }}}})");
    const auto rows = compareSections(item, {});
    CHECK(rows[2].label == "DNSSEC");
    CHECK(rows[2].left == "Max NSEC3 iterations = 12\nWeak DS digests = SHA-1");
    CHECK(rows[2].different);
    CHECK(rows[8].left == "Title = Weak digest");
}

TEST_CASE("Failed shells stay failed while populated error reports are partial")
{
    Model model;
    const auto check = [&](std::string_view json, bool populated) {
        auto report = parseReport(json);
        report["errors"] = JsonArray{JsonObject{{"message", "timeout"}}, JsonObject{{"message", "failed"}}};
        CHECK(hasPopulatedResults(report) == populated);
        model.setItems({{{"report", report}}});
        CHECK(model.cellText(0, Model::StateColumn) == (populated ? "Partial" : "Failed"));
        CHECK(model.cellText(0, Model::ErrorColumn) == "timeout; failed");
        CHECK(model.partialCount() == (populated ? 1 : 0));
        CHECK(model.errorCount() == (populated ? 0 : 1));
    };
    for (auto shell : {
             R"({"dns":{"mode":"query"}})",
             R"({"dns":{"messages":[{"name":"a","error":"timeout","rcode":"FAIL"}]}})",
             R"({"diagnosis":{"domain":"a","dns":{"inventory":{"method":"inventory"}},"policies":{}}})",
             R"({"investigation":{"domain":"a","summary":"  ","homepage":{}}})",
             R"({"registration":{"object":{"name":" ","extras":{}},"route":{"endpoint":""}}})",
             R"({"dns":{"trace":[{"server":"a","error":"failed"}],"remote":[{"error":"x","status":"down"}]}})"})
        check(shell, false);
    for (auto populated : {
             R"({"registration":{"object":{"extras":{"name":"a"}}}})",
             R"({"registration":{"route":{"endpoint":"example"}}})",
             R"({"dns":{"trace":[{"server":"a"}]}})",
             R"({"dns":{"remote":[{"status":"ok"}]}})",
             R"({"dns":{"messages":[{"rcode":"NXDOMAIN"}]}})",
             R"({"dns":{"transfer":{"nameservers":["a"]}}})",
             R"({"diagnosis":{"delegation":{"differences":[{}]}}})",
             R"({"diagnosis":{"policies":{"spf":{}}}})",
             R"({"investigation":{"links":[{}]}})",
             R"({"findings":[{}]})"})
        check(populated, true);
}

TEST_CASE("Batch model keeps source identity for 1000 rows through streaming, filtering, sorting and retry")
{
    Model model;
    Strings targets;
    for (int i = 0; i < 1000; ++i)
        targets.push_back("target-" + std::to_string(10999 - i).substr(1));
    model.setTargets(targets);
    CHECK(model.sourceRowCount() == 1000);
    CHECK(model.visibleRowCount() == 1000);
    CHECK(model.pendingCount() == 1000);
    CHECK(model.cellText(0, Model::StateColumn) == "Queued");
    model.setStatusFilter(Model::PendingStatus);
    for (int i = 0; i < 1000; ++i) {
        JsonObject report;
        if (i < 2)
            report["errors"] = JsonArray{JsonObject{{"message", "timeout"}}};
        if (i == 1)
            report["investigation"] = JsonObject{{"summary", "Web Platform"}};
        model.setItem(i, {{"input", targets[i]}, {"report", report}});
    }
    CHECK(model.visibleRowCount() == 0);
    CHECK(model.errorCount() == 1);
    CHECK(model.partialCount() == 1);
    model.setStatusFilter(Model::OkStatus);
    CHECK(model.visibleRowCount() == 998);
    model.setStatusFilter(Model::PartialStatus);
    model.setSearchText("  PLATFORM ");
    REQUIRE(model.visibleRowCount() == 1);
    CHECK(model.sourceIndexForVisibleRow(0) == 1);
    model.setSearchText("timeout");
    CHECK(model.visibleRowCount() == 0);
    model.setSearchText("TARGET-0999");
    model.setStatusFilter(Model::ErrorStatus);
    REQUIRE(model.visibleRowCount() == 1);
    CHECK(model.sourceIndexForVisibleRow(0) == 0);
    model.setSearchText("");
    model.setStatusFilter(-1);
    model.setSort(Model::TargetColumn, true);
    for (int i = 0; i < 1000; ++i) {
        CHECK(model.sourceIndexForVisibleRow(i) == 999 - i);
        CHECK(model.visibleRowForSourceIndex(999 - i) == i);
        CHECK(model.cellText(i, Model::TargetColumn) == targets[999 - i]);
    }
    const int retry = model.sourceIndexForVisibleRow(999);
    model.markPending(retry);
    model.setStatusFilter(Model::PendingStatus);
    CHECK(model.visibleRowForSourceIndex(retry) == 0);
    CHECK(model.visibleRowForSourceIndex(1) == -1);
    CHECK(model.cellText(0, Model::StateColumn) == "Queued for retry");
    model.setItem(retry, {{"input", targets[retry]}});
    CHECK(model.visibleRowCount() == 0);
    model.setStatusFilter(-1);
    model.setSort(Model::TargetColumn, false);
    CHECK(model.cellText(0, Model::StateColumn) == "Complete");
    CHECK(model.cellText(1, Model::StateColumn) == "Partial");
    CHECK(model.errorCount() == 0);
    CHECK(model.sourceIndexForVisibleRow(1000) == -1);
    CHECK(model.itemAtSource(-1).empty());
    CHECK(model.cellText(-1, 0).empty());
}

TEST_CASE("Batch columns, numeric DNS ordering, raw fetch and pending settlement")
{
    const auto item = [](int count) {
        JsonArray records;
        for (int i = 0; i < count; ++i)
            records.emplace_back(JsonObject{{"type", "A"}, {"value", std::to_string(i)}});
        auto value = parseReport(R"({"raw_available":true,"raw_omitted":true,"report":{
            "registration":{"route":{"protocol":"rdap"},"object":{"registrar":"École",
                "events":[{"action":"EXPIRY","date":"2029"},{"action":"expires","date":"2030"}]}},
            "investigation":{"summary":"Server"}
        }})");
        value["input"] = std::to_string(count);
        JsonUtil::ensureObject(value, "report")["dns"] = JsonObject{{"inventory", JsonObject{{"records", records}}}};
        return value;
    };
    Model model;
    model.setItems({item(10), item(2), item(0), JsonObject{}});
    model.setSort(Model::DnsRecordsColumn);
    CHECK(model.cellText(0, Model::DnsRecordsColumn).empty());
    CHECK(model.cellText(1, Model::DnsRecordsColumn) == "0");
    CHECK(model.cellText(2, Model::DnsRecordsColumn) == "2");
    CHECK(model.cellText(3, Model::DnsRecordsColumn) == "10");
    model.setSearchText("éCOLE");
    CHECK(model.visibleRowCount() == 3);
    model.setSort(Model::DnsRecordsColumn, false);
    const Strings cells{"10", "Complete", "2029", "École", "10", "Server", "RDAP", ""};
    REQUIRE(static_cast<std::size_t>(Model::ColumnCount) == cells.size());
    for (int col = 0; col < Model::ColumnCount; ++col) {
        CHECK(!Model::headerText(col).empty());
        CHECK(model.cellText(0, col) == cells[col]);
    }
    CHECK(model.needsRawFetch(1));
    model.markPending(1, "Retry");
    model.setRawSources(1, JsonArray{"sample"});
    CHECK(!model.needsRawFetch(1));
    CHECK(!JsonUtil::getBoolOr(model.itemAtSource(1), "raw_omitted", true));
    CHECK(model.pendingCount() == 1);
    model.settlePending(true, "stopped");
    CHECK(model.cellText(1, Model::StateColumn) == "Canceled");
    CHECK(model.cellText(1, Model::ErrorColumn) == "stopped");
    CHECK(model.errorCount() == 1);
    model.markPending(1);
    model.settlePending(false, "disconnected");
    CHECK(model.cellText(1, Model::StateColumn) == "Failed");
    CHECK(model.cellText(1, Model::ErrorColumn) == "disconnected");
    CHECK(model.cellText(0, Model::StateColumn) == "Complete");
    CHECK(model.pendingCount() == 0);
}

} // namespace

WHODIS_TEST_MAIN()
