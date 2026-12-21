#include "ResultWidget.h"

#include "ExternalLinks.h"
#include "SettingsStore.h"

#include <algorithm>
#include <cmath>
#include <regex>
#include <set>

#include <nuski/ui/desktop_controls.h>

using namespace nuski::ui;
using namespace JsonUtil;

namespace {
using Row = DataGridView::Row;
using Rows = std::vector<Row>;
using Strings = std::vector<std::string>;
using ReportView::details;
using ReportView::fieldLabel;
using ReportView::joined;
using ReportView::yesNo;

constexpr const char* tabNames[] = {
    "Overview", "Stack", "Research", "Related", "DNS", "Compare",
    "Delegation", "Services", "Findings", "Errors", "Contacts", "Raw"
};
constexpr auto splitterKey = "result/layout-v1/stack-splitter";

const Value& field(const Object& parent, std::string_view key)
{
    static const Value empty;
    const auto* result = JsonUtil::find(parent, key);
    return result ? *result : empty;
}

const Object& object(const Value& value)
{
    static const Object empty;
    const auto* result = asObject(value);
    return result ? *result : empty;
}

const Object& child(const Object& parent, std::string_view key)
{
    return object(field(parent, key));
}

const Array& array(const Object& parent, std::string_view key)
{
    static const Array empty;
    const auto* result = getArray(parent, key);
    return result ? *result : empty;
}

std::int64_t integer(const Object& obj, std::string_view key)
{
    if (auto n = getInt64(obj, key))
        return *n;
    const auto n = getNumberOr(obj, key);
    return n >= -0x1p63 && n < 0x1p63 && n == std::trunc(n) ? static_cast<std::int64_t>(n) : 0;
}

std::string number(const Object& obj, std::string_view key)
{
    return std::to_string(integer(obj, key));
}

Row row(std::initializer_list<std::string> values)
{
    Row result;
    result.cells.reserve(values.size());
    for (const auto& text : values)
        result.cells.push_back({text});
    return result;
}

Row group(std::string label, bool selectable = true, bool expanded = true)
{
    auto result = row({label, ""});
    result.isGroup = true;
    result.cells.front().bold = true;
    result.selectable = selectable;
    result.expanded = expanded;
    return result;
}

void addValue(Row& parent, const std::string& label, const std::string& text)
{
    if (!trimAscii(text).empty())
        parent.children.push_back(row({label, text}));
}

Row registrationGroup(const Object& info, const Object& query)
{
    auto result = group("Registration");
    addValue(result, "Name", getStringOr(info, "name", getStringOr(query, "canonical")));
    addValue(result, "Unicode name", getStringOr(info, "unicode_name"));
    addValue(result, "Handle", getStringOr(info, "handle"));
    addValue(result, "Registrar", getStringOr(info, "registrar"));
    addValue(result, "Registrar IANA ID", details(field(info, "registrar_iana_id")));
    addValue(result, "Redactions", details(field(info, "redactions")));
    addValue(result, "RDAP secure DNS", details(field(info, "secure_dns")));
    addValue(result, "Parent links", joined(field(info, "parent_links")));
    for (auto key : {"start_address", "end_address", "country", "asn_type"})
        addValue(result, fieldLabel(key), details(field(info, key)));
    addValue(result, "Registry", getStringOr(info, "registry"));
    addValue(result, "Status", joined(field(info, "status")));
    addValue(result, "DNSSEC", getStringOr(info, "dnssec"));
    addValue(result, "Network", getStringOr(info, "network_type"));
    addValue(result, "CIDR", joined(field(info, "cidr")));
    addValue(result, "ASN", details(field(info, "asn")));
    addValue(result, "ASN name", getStringOr(info, "asn_name"));
    return result;
}

Rows registrationRows(const Object& result, const Object& query, const std::string& retrieved)
{
    const auto& info = child(result, "object");
    Rows rows{registrationGroup(info, query)};
    auto timeline = group("Timeline");
    for (const auto& [action, date] : ReportView::consolidatedEvents(array(info, "events")))
        addValue(timeline, action, date);
    if (!timeline.children.empty())
        rows.push_back(std::move(timeline));

    const auto& servers = array(info, "nameservers");
    if (!servers.empty()) {
        auto names = group("Nameservers");
        for (const auto& server : servers)
            names.children.push_back(row({std::string(asString(server).value_or("")), ""}));
        rows.push_back(std::move(names));
    }
    const auto& route = child(result, "route");
    auto source = group("Source");
    addValue(source, "Protocol", toUpperAscii(getStringOr(route, "protocol")));
    addValue(source, "Authority", getStringOr(route, "endpoint"));
    addValue(source, "Discovery", getStringOr(route, "discovery_source"));
    addValue(source, "Reason", getStringOr(route, "reason"));
    addValue(source, "Retrieved", retrieved);
    rows.push_back(std::move(source));

    const auto& notices = array(info, "notices");
    if (!notices.empty()) {
        auto entries = group("Notices (" + std::to_string(notices.size()) + ")", true, false);
        for (const auto& notice : notices) {
            auto entry = row({getStringOr(object(notice), "title"), ""});
            entry.expanded = false;
            addValue(entry, "Description", joined(field(object(notice), "description")));
            addValue(entry, "Links", joined(field(object(notice), "links")));
            entries.children.push_back(std::move(entry));
        }
        rows.push_back(std::move(entries));
    }
    return rows;
}

struct Bucket {
    std::string_view key;
    const char* label;
};

constexpr Bucket buckets[] = {
    {"platform", "Web platform"}, {"commerce", "Commerce"}, {"extensions", "Plugins and forms"},
    {"themes", "Theme"}, {"optimization", "Optimization"}, {"server", "Server / edge"},
    {"hosting", "Hosting"}, {"network", "Network owner"}, {"dns", "DNS provider"},
    {"mail", "Mail"}, {"analytics_security", "Analytics / security"}, {"other", "Other"}
};

std::size_t bucketIndex(const Object& component)
{
    auto key = ReportView::technologyGroupKey(component);
    if (key == "web_application" || key == "framework")
        key = "platform";
    else if (key == "web_server" || key == "edge")
        key = "server";
    else if (key == "analytics" || key == "security")
        key = "analytics_security";
    const auto category = toLowerAscii(trimAscii(getStringOr(component, "category")));
    for (std::size_t i = 0; i < std::size(buckets); ++i)
        if (buckets[i].key == key || buckets[i].key == category)
            return i;
    return std::size(buckets) - 1;
}

Row technologySummary(const Object& investigation)
{
    std::array<Strings, std::size(buckets)> names;
    std::array<std::set<std::string>, std::size(buckets)> seen;
    for (const auto& value : array(investigation, "components")) {
        const auto& component = object(value);
        const auto confidence = toLowerAscii(trimAscii(getStringOr(component, "confidence")));
        const auto name = trimAscii(getStringOr(component, "name"));
        if (name.empty() || (confidence != "high" && confidence != "medium"))
            continue;
        const auto i = bucketIndex(component);
        if (seen[i].insert(ReportView::caseFold(name)).second)
            names[i].push_back(name);
    }
    auto summary = group("Technology & infrastructure");
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto& list = names[i];
        if (list.empty())
            continue;
        auto display = joinStrings({list.begin(), list.begin() + std::min<std::size_t>(3, list.size())}, ", ");
        if (list.size() > 3)
            display += " +" + std::to_string(list.size() - 3);
        auto entry = row({buckets[i].label, display});
        entry.cells[1].tooltip = joinStrings(list, "\n");
        summary.children.push_back(std::move(entry));
    }
    if (summary.children.empty())
        addValue(summary, "Profile", getStringOr(investigation, "summary"));
    return summary;
}

Row homepageGroup(const Object& home)
{
    const auto& assets = child(home, "assets");
    const auto& meta = child(home, "metadata");
    const auto& security = child(home, "security");
    const auto& access = child(home, "accessibility");
    auto result = group("Homepage observations");
    Strings parts{number(home, "status"), getStringOr(home, "http_version"),
                  getStringOr(home, "content_encoding"), ReportView::byteCount(integer(home, "decoded_bytes"))};
    std::erase(parts, "");
    addValue(result, "Response", joinStrings(parts, " · "));
    const bool markup = getBoolOr(home, "markup_analyzed");
    if (markup) {
        addValue(result, "Delivery", "HTML " + getStringOr(home, "html_minification") + " · "
            + number(assets, "scripts") + " scripts (" + number(assets, "potentially_blocking_scripts")
            + " potentially blocking) · " + number(assets, "stylesheets") + " styles · "
            + number(assets, "third_party_origin_total") + " third-party origins");
        addValue(result, "SEO basics", "title " + yesNo(getBoolOr(meta, "title"))
            + " · description " + yesNo(getBoolOr(meta, "meta_description"))
            + " · canonical " + yesNo(!getStringOr(meta, "canonical_url").empty())
            + " · viewport " + yesNo(getBoolOr(meta, "viewport")) + " · H1 " + number(meta, "h1_count")
            + " · JSON-LD " + number(meta, "structured_data"));
    } else {
        addValue(result, "Markup", "Not analyzed; only response-header observations are available.");
    }
    int count = 0;
    for (auto key : {"hsts", "csp", "frame_protection", "no_sniff", "referrer_policy", "permissions_policy"})
        count += getBoolOr(security, key);
    addValue(result, "Security headers", std::to_string(count) + " of 6 observed · HTTPS "
        + yesNo(getBoolOr(security, "https")) + " · mixed-content references "
        + number(security, "mixed_content_references"));
    if (markup)
        addValue(result, "Accessibility markers", "language " + yesNo(getBoolOr(access, "language"))
            + " · missing alt " + number(access, "images_missing_alt") + "/" + number(assets, "images")
            + " · unlabeled controls " + number(access, "form_controls_missing_label") + "/"
            + number(access, "form_controls"));
    return result;
}

Rows overviewRows(const Object& report)
{
    const auto& registration = child(report, "registration");
    const auto& subject = child(report, "subject");
    const auto observed = getStringOr(report, "observed_at");
    Rows rows;
    if (registration.empty()) {
        auto operation = group("Operation");
        addValue(operation, "Target", getStringOr(subject, "canonical"));
        addValue(operation, "Action", getStringOr(report, "operation"));
        addValue(operation, "Retrieved", observed);
        rows.push_back(std::move(operation));
    } else {
        rows = registrationRows(registration, subject, observed);
    }
    const auto& investigation = child(report, "investigation");
    if (!investigation.empty()) {
        auto summary = technologySummary(investigation);
        if (!summary.children.empty())
            rows.insert(rows.begin() + 1, std::move(summary));
        const auto& home = child(investigation, "homepage");
        if (!home.empty())
            rows.insert(rows.begin() + std::min<std::size_t>(2, rows.size()), homepageGroup(home));
    }
    auto hygiene = child(ReportView::reportDNS(report), "dnssec_hygiene");
    hygiene.erase("findings");
    if (!hygiene.empty()) {
        auto section = group("DNSSEC hygiene");
        for (const auto& [key, value] : hygiene)
            addValue(section, fieldLabel(key), details(value));
        rows.push_back(std::move(section));
    }
    return rows;
}

Rows dnsRows(const Object& dns)
{
    Rows rows;
    for (const auto& value : ReportView::operationRecords(dns)) {
        const auto& record = object(value);
        auto entry = row({getStringOr(record, "type"), getStringOr(record, "name"),
                          number(record, "ttl"), getStringOr(record, "value")});
        entry.cells[2].sortInt = integer(record, "ttl");
        rows.push_back(std::move(entry));
    }
    return rows;
}

std::string queryLabel(const Object& message)
{
    return trimAscii(getStringOr(message, "name") + " " + getStringOr(message, "type"));
}

using Differences = std::map<std::string, const Object*>;

Row comparisonRow(const Object& message, bool comparable, Differences& queries, Differences& legacy)
{
    const auto resolver = getStringOr(message, "resolver");
    auto difference = queries.extract(ReportView::comparisonKey(message));
    if (!difference || difference.mapped()->empty())
        difference = legacy.extract(resolver);
    const auto query = queryLabel(message);
    const auto error = getStringOr(message, "error");
    if (!error.empty())
        return row({query, resolver, "Failed", error});
    if (difference && !difference.mapped()->empty())
        return row({query, resolver, "Different", ReportView::differenceDetails(*difference.mapped())});
    return row({query, resolver, comparable ? "Agrees" : "Single response",
                ReportView::comparisonDetails(message)});
}

Rows comparisonRows(const Object& dns)
{
    const auto& differences = array(dns, "differences");
    if (getStringOr(dns, "mode") != "compare" && differences.empty()
        && !dns.contains("consensus_groups") && !dns.contains("consensus_split"))
        return {};

    Differences queries, legacy;
    for (const auto& value : differences) {
        const auto& diff = object(value);
        if (getStringOr(diff, "name").empty())
            legacy[getStringOr(diff, "resolver")] = &diff;
        else
            queries[ReportView::comparisonKey(diff)] = &diff;
    }
    const auto& messages = array(dns, "messages");
    std::map<std::string, std::set<std::string>> usable;
    for (std::size_t i = 0; i < messages.size(); ++i) {
        const auto& message = object(messages[i]);
        if (!trimAscii(getStringOr(message, "error")).empty())
            continue;
        const auto resolver = trimAscii(getStringOr(message, "resolver"));
        usable[ReportView::comparisonQueryKey(message)].insert(resolver.empty() ? "#" + std::to_string(i) : resolver);
    }
    Rows rows;
    for (const auto& value : messages) {
        const auto& message = object(value);
        const bool comparable = usable[ReportView::comparisonQueryKey(message)].size() >= 2;
        rows.push_back(comparisonRow(message, comparable, queries, legacy));
    }
    for (const auto* remaining : {&queries, &legacy})
        for (const auto& [key, diff] : *remaining)
            rows.push_back(row({queryLabel(*diff), getStringOr(*diff, "resolver"), "Different",
                                ReportView::differenceDetails(*diff)}));

    for (const auto& value : array(dns, "consensus_groups")) {
        const auto& entry = object(value);
        rows.push_back(row({getStringOr(entry, "name") + " " + getStringOr(entry, "type"),
            joined(field(entry, "resolvers")), getBoolOr(entry, "selected") ? "Selected consensus" : "Consensus group",
            details(field(entry, "answers"))}));
    }
    if (dns.contains("consensus_split") || dns.contains("consensus_answers"))
        rows.push_back(row({"Consensus", "", getBoolOr(dns, "consensus_split") ? "Split" : "United",
                            details(field(dns, "consensus_answers"))}));
    if (rows.empty())
        rows.push_back(row({"", "All resolvers", "No comparable responses",
                            "At least two successful resolver responses are required to compare answers."}));
    return rows;
}

Rows delegationRows(const Object& report)
{
    const auto& dns = ReportView::reportDNS(report);
    const auto& diagnosis = child(child(report, "diagnosis"), "delegation");
    const auto& delegation = diagnosis.empty() ? dns : diagnosis;
    Rows rows;
    for (const auto& value : array(delegation, "trace")) {
        const auto& hop = object(value);
        rows.push_back(row({std::to_string(rows.size() + 1), getStringOr(hop, "zone"), getStringOr(hop, "server"),
            getStringOr(hop, "error", getStringOr(hop, "rcode")), joined(field(hop, "nameservers")),
            joined(field(hop, "addresses"))}));
    }
    auto health = child(getObject(delegation, "delegation_health") ? delegation : dns, "delegation_health");
    health.erase("findings");
    if (!health.empty()) {
        auto summary = health;
        for (auto key : {"zone", "lame_servers", "child_ns", "addresses"})
            summary.erase(key);
        rows.push_back(row({"Health", getStringOr(health, "zone"), joined(field(health, "lame_servers")),
            details(summary), joined(field(health, "child_ns")), details(field(health, "addresses"))}));
    }
    return rows;
}

std::string reachability(const Object& probe)
{
    return getBoolOr(probe, "reachable") ? "Reachable" : "Failed";
}

Rows serviceRows(const Object& report)
{
    Rows rows;
    const auto& diagnosis = child(report, "diagnosis");
    const auto domain = getStringOr(diagnosis, "domain");
    for (const auto& [key, policy] : child(diagnosis, "policies"))
        rows.push_back(row({fieldLabel(key), domain, "Published", details(policy)}));
    for (auto key : {"spf", "dmarc", "tlsa", "null_mx", "mta_sts"})
        if (diagnosis.contains(key))
            rows.push_back(row({fieldLabel(key), domain, "Analysis", details(field(diagnosis, key))}));
    for (const auto* probes : {&array(ReportView::reportDNS(report), "remote"), &array(diagnosis, "remote_probes")}) {
        for (const auto& value : *probes) {
            const auto& probe = object(value);
            rows.push_back(row({"Globalping", getStringOr(probe, "location"),
                getStringOr(probe, "error", getStringOr(probe, "status")), details(value)}));
        }
    }
    for (const auto& value : array(diagnosis, "reachability")) {
        const auto& probe = object(value);
        rows.push_back(row({"Network", getStringOr(probe, "address"), reachability(probe), getStringOr(probe, "error")}));
    }
    for (const auto& value : array(diagnosis, "http")) {
        const auto& probe = object(value);
        rows.push_back(row({"HTTP", getStringOr(probe, "url"), getStringOr(probe, "error", number(probe, "status")),
                            details(value)}));
    }
    for (const auto& value : array(diagnosis, "tls")) {
        const auto& probe = object(value);
        rows.push_back(row({"TLS", getStringOr(probe, "server_name"),
                            getBoolOr(probe, "verified") ? "Verified" : "Failed", details(value)}));
    }
    for (const auto& value : array(diagnosis, "mail")) {
        const auto& probe = object(value);
        rows.push_back(row({"SMTP", getStringOr(probe, "host"), reachability(probe), details(value)}));
    }
    for (const auto& value : array(diagnosis, "services")) {
        const auto& probe = object(value);
        rows.push_back(row({getStringOr(probe, "source"), getStringOr(probe, "target") + ":" + number(probe, "port"),
                            reachability(probe), getStringOr(probe, "name")}));
    }
    for (const auto& value : array(diagnosis, "path")) {
        const auto& hop = object(value);
        rows.push_back(row({"Path hop " + number(hop, "hop"), getStringOr(hop, "address"),
                            getBoolOr(hop, "reached") ? "Destination" : "Transit", getStringOr(hop, "error")}));
    }
    return rows;
}

Rows contactRows(const Object& registration)
{
    Rows rows;
    std::deque<const Array*> pending{&array(child(registration, "object"), "entities")};
    while (!pending.empty()) {
        const auto& entities = *pending.front();
        pending.pop_front();
        for (const auto& value : entities) {
            const auto& entity = object(value);
            if (const auto* nested = getArray(entity, "entities"))
                pending.push_back(nested);
            rows.push_back(row({joined(field(entity, "roles")), getStringOr(entity, "name"),
                getStringOr(entity, "handle"), getStringOr(entity, "email"), getStringOr(entity, "phone"),
                getStringOr(entity, "organization"), joined(field(entity, "address")), details(field(entity, "public_ids"))}));
        }
    }
    return rows;
}

Rows errorRows(const Object& report)
{
    Rows rows;
    for (const auto& value : array(report, "errors")) {
        const auto& error = object(value);
        rows.push_back(row({getStringOr(error, "operation"), getStringOr(error, "kind"), getStringOr(error, "message")}));
    }
    return rows;
}

Rows findingRows(const Object& report)
{
    Rows rows;
    for (auto& value : ReportView::findings(report)) {
        const auto& finding = object(value);
        auto entry = row({toUpperAscii(getStringOr(finding, "severity")), getStringOr(finding, "title"),
                          getStringOr(finding, "summary")});
        entry.cells[0].userData = std::move(value);
        rows.push_back(std::move(entry));
    }
    return rows;
}

Rows relatedRows(const Object& investigation)
{
    Rows rows;
    for (const auto& value : array(investigation, "related")) {
        const auto& obs = object(value);
        Strings sources{trimAscii(getStringOr(obs, "provider")), trimAscii(getStringOr(obs, "source"))};
        std::erase(sources, "");
        if (sources.size() == 2 && sources[0] == sources[1])
            sources.pop_back();
        rows.push_back(row({getStringOr(obs, "hostname"), getStringOr(obs, "address"),
            getStringOr(obs, "first_seen"), getStringOr(obs, "last_seen"), toUpperAscii(getStringOr(obs, "current")),
            joined(field(obs, "current_values")), joinStrings(sources, " · "), details(field(obs, "asn")),
            getStringOr(obs, "record_type")}));
    }
    return rows;
}

std::string relatedTooltip(const Object& investigation)
{
    const auto count = array(investigation, "related").size();
    const auto total = integer(investigation, "related_total");
    if (std::cmp_greater(total, count))
        return "Showing " + std::to_string(count) + " of " + std::to_string(total)
            + " passive observations. These are not ownership claims.";
    return "Passive observations are historical provider data, not ownership claims.";
}

std::string componentName(const Object& component)
{
    auto name = getStringOr(component, "name");
    const auto version = getStringOr(component, "version");
    if (!version.empty())
        name += " " + version;
    return name;
}

Rows stackRows(const Object& investigation)
{
    Rows rows;
    std::map<std::string, std::size_t> groups;
    for (const auto& value : array(investigation, "components")) {
        const auto& component = object(value);
        const auto key = ReportView::technologyGroupKey(component);
        const auto [it, inserted] = groups.emplace(key, rows.size());
        if (inserted)
            rows.push_back(group(ReportView::technologyGroupLabel(key), false));
        auto role = getStringOr(component, "role");
        const auto parent = getStringOr(component, "parent");
        if (!parent.empty())
            role = role.empty() ? parent : role + " · " + parent;
        auto entry = row({"", componentName(component), role, toUpperAscii(getStringOr(component, "confidence"))});
        entry.cells[0].userData = value;
        entry.cells[1].userData = "component";
        rows[it->second].children.push_back(std::move(entry));
    }
    const auto& networks = array(investigation, "networks");
    if (!networks.empty()) {
        rows.push_back(group("Network attribution", false));
        for (const auto& value : networks) {
            const auto& network = object(value);
            auto entry = row({getStringOr(network, "address"), getStringOr(network, "provider"), "Network owner", "HIGH"});
            entry.cells[0].userData = value;
            entry.cells[1].userData = "network";
            rows.back().children.push_back(std::move(entry));
        }
    }
    const auto& warnings = array(investigation, "warnings");
    if (!warnings.empty()) {
        rows.push_back(group("Notes", false, false));
        for (const auto& value : warnings)
            rows.back().children.push_back(row({"Note", std::string(asString(value).value_or("")), "", ""}));
    }
    return rows;
}

struct StackDetails {
    std::string title = "Details";
    std::string summary = "Select a technology, network, link, or note to see its details.";
    Rows evidence{};
};

StackDetails componentDetails(const Object& component)
{
    StackDetails result;
    result.title = componentName(component);
    result.summary = getStringOr(component, "summary");
    if (result.summary.empty())
        result.summary = getStringOr(component, "role");
    Strings context;
    if (auto parent = getStringOr(component, "parent"); !parent.empty())
        context.push_back("Parent: " + parent);
    if (!array(component, "traits").empty())
        context.push_back("Traits: " + joined(field(component, "traits")));
    if (!array(component, "basis").empty())
        context.push_back("Basis: " + joined(field(component, "basis")));
    if (!context.empty())
        result.summary += "\n" + joinStrings(context, " · ");
    const auto& evidence = array(component, "evidence");
    const auto total = integer(component, "evidence_total");
    if (std::cmp_greater(total, evidence.size()))
        result.summary += "\nShowing " + std::to_string(evidence.size()) + " of "
            + std::to_string(total) + " evidence signals.";
    for (const auto& entry : evidence) {
        const auto& signal = object(entry);
        const auto text = getStringOr(signal, "value");
        if (!trimAscii(text).empty())
            result.evidence.push_back(row({getStringOr(signal, "source"), getStringOr(signal, "subject"),
                                           getStringOr(signal, "field"), text}));
    }
    return result;
}

StackDetails networkDetails(const Object& network)
{
    StackDetails result;
    const auto address = getStringOr(network, "address");
    const auto provider = getStringOr(network, "provider");
    const auto owner = getStringOr(network, "operator", getStringOr(network, "network_name"));
    result.title = provider.empty() ? address : address + " — " + provider;
    result.summary = owner.empty() ? "Public network attribution" : "Registered operator: " + owner;
    const auto append = [&](const std::string& label, const std::string& text) {
        if (!trimAscii(text).empty())
            result.evidence.push_back(row({getStringOr(network, "source"), address, label, text}));
    };
    append("Provider", provider);
    append("Operator", owner);
    append("PTR", joined(field(network, "ptr")));
    append("CIDR", joined(field(network, "cidr")));
    append("Country", getStringOr(network, "country"));
    for (auto key : {"fcrdns", "cloud_provider", "cloud_service", "cloud_region", "cloud_prefix",
                     "cloud_source", "origin_asn", "origin_source", "rpki_status"})
        append(fieldLabel(key), details(field(network, key)));
    return result;
}

StackDetails selectedDetails(const DataGridView& grid)
{
    if (grid.currentRow() >= grid.rowCount())
        return {};
    const auto& cells = grid.row(grid.currentRow()).cells;
    const auto kind = asString(cells[1].userData);
    if (kind == "component")
        return componentDetails(object(cells[0].userData));
    if (kind == "network")
        return networkDetails(object(cells[0].userData));
    return {"Note", cells[1].text};
}

std::string linkAt(const DataGridView& grid, std::size_t index)
{
    if (index >= grid.rowCount())
        return {};
    return std::string(asString(grid.row(index).cells[0].userData).value_or(""));
}

std::string detailText(const WrappedTextView& text)
{
    return text.hasSelection() ? text.selectedText() : text.text();
}

// The grid emits activation for Return and double clicks. Observe selection only
// during a left press so navigation and right clicks leave Findings in place.
class FindingsPage final : public FlexBox {
public:
    FindingsPage() : FlexBox(Direction::Column) {}

    Widget* hitTest(float x, float y) override
    {
        auto* hit = FlexBox::hitTest(x, y);
        if (hit == &grid() && y >= bounds.y + DataGridView::headerHeight)
            return this;
        return hit;
    }

    bool onPointer(const PointerButtonEvent& e, UiContext& ctx) override
    {
        if (e.pressed)
            ctx.focus(&grid());
        bool selected = false;
        auto connection = grid().selectionChanged.connect([&] { selected = true; });
        const bool handled = grid().onPointer(e, ctx);
        if (selected && e.pressed && e.button == MouseButton::Left && e.clickCount == 1)
            grid().cellActivated.emit(grid().currentRow(), grid().currentCol());
        return handled;
    }

    bool onMove(const PointerMoveEvent& e, UiContext& ctx) override
    {
        return grid().onMove(e, ctx);
    }

    bool canConsumeScroll(float dx, float dy) const override { return grid().canConsumeScroll(dx, dy); }
    bool onScroll(const ScrollEvent& e, UiContext& ctx) override { return grid().onScroll(e, ctx); }
    void onCancel() override { grid().onCancel(); }

private:
    DataGridView& grid() const { return static_cast<DataGridView&>(*children().front()); }
};

WrappedTextView& addText(Widget& parent, const char* id, const char* name)
{
    auto& text = parent.emplace<WrappedTextView>();
    text.semanticId = id;
    text.accessibleName = name;
    return text;
}

FlexBox& addPages(StackBox& pages)
{
    auto& empty = pages.emplace<FlexBox>(Direction::Column);
    empty.align = Align::Center;
    empty.justify = Justify::Center;
    auto& label = empty.emplace<Label>("Enter a domain, IP address, ASN, or URL to begin.");
    label.wordWrap = true;
    label.semanticId = "emptyResult";
    return pages.emplace<FlexBox>(Direction::Column);
}
} // namespace

ResultWidget::ResultWidget()
    : pages_(emplace<StackBox>())
    , reportPage_(addPages(pages_))
    , tabs_(reportPage_.emplace<ClosableTabBar>())
    , views_(reportPage_.emplace<StackBox>())
    , findingEvidence_(addText(reportPage_, "findingEvidence", "Finding evidence"))
{
    tabs_.semanticId = "resultTabs";
    tabs_.accessibleName = "Result sections";
    views_.flexGrow = 1;
    findingEvidence_.maxSize.height = 130;
    findingEvidence_.visible = false;
    buildPages();
    keep(tabs_.changed.connect([this](std::size_t index) {
        if (index >= visibleTabs_.size())
            return;
        views_.active = visibleTabs_[index];
        findingEvidence_.visible = false;
        selectionAvailabilityChanged.emit();
    }));
    for (auto* text : {detailTitle_, detailSummary_, rawText_, &findingEvidence_})
        keep(text->selectionChanged.connect([this] { selectionAvailabilityChanged.emit(); }));
}

SizeF ResultWidget::measure(float w, float h)
{
    return sized(pages_.measure(w, h));
}

void ResultWidget::arrange(RectF box)
{
    setBounds(box);
    pages_.arrange(box);
}

DataGridView& ResultWidget::makeGrid(Widget& parent, std::string id, std::string key,
                                    std::vector<DataGridView::ColumnConfig> columns)
{
    const bool tree = id.ends_with("Tree");
    std::vector<int> weights;
    for (auto& column : columns) {
        column.sortable = !tree;
        column.numeric = column.title == "TTL";
        weights.push_back(column.weight);
    }
    auto& grid = parent.emplace<DataGridView>(std::move(columns));
    grid.semanticId = id;
    grid.accessibleName = fieldLabel(key);
    grid.flexGrow = 1;
    grid.configurePersistence("result/layout-v1/" + key, std::move(weights));
    keep(grid.selectionChanged.connect([this, &grid] {
        if (grid.hasSelection())
            lastSelection_ = &grid;
        if (&grid == grids_[Stack])
            updateStackDetails();
        if (&grid == grids_[Research])
            openResearch_->states.enabled = copyResearch_->states.enabled = !researchUrl().empty();
        selectionAvailabilityChanged.emit();
    }));
    keep(grid.contextMenuRequested.connect([this, &grid](std::size_t r, std::size_t c, float x, float y) {
        showMenu(contextMenuItems(grid, r, c), {x, y, 1, 1});
    }));
    return grid;
}

void ResultWidget::buildPages()
{
    grids_[Overview] = &makeGrid(views_, "overviewTree", "overview", {{"Field", 2}, {"Value", 5}});
    buildStack();
    buildResearch();
    grids_[Related] = &makeGrid(views_, "relatedTable", "related", {
        {"Hostname", 4}, {"Observed IP", 3}, {"First seen", 3}, {"Last seen", 3}, {"Now", 2},
        {"Current DNS", 4}, {"Source", 3}, {"ASN", 2}, {"Record type", 2}});
    grids_[DNS] = &makeGrid(views_, "dnsTable", "dns", {
        {"Type", 1}, {"Name", 3}, {"TTL", 1}, {"Value", 6}});
    grids_[Compare] = &makeGrid(views_, "compareTable", "compare", {
        {"Query", 3}, {"Resolver", 3}, {"Result", 2}, {"Details", 5}});
    grids_[Delegation] = &makeGrid(views_, "delegationTable", "delegation", {
        {"Hop", 1}, {"Zone", 2}, {"Server", 3}, {"Result", 2}, {"Nameservers", 4}, {"Addresses", 4}});
    grids_[Services] = &makeGrid(views_, "servicesTable", "services", {
        {"Category", 2}, {"Endpoint", 4}, {"Result", 2}, {"Details", 5}});
    grids_[Findings] = &makeGrid(views_.emplace<FindingsPage>(), "findingsTable", "findings", {
        {"Result", 1}, {"Check", 3}, {"Summary", 7}});
    keep(grids_[Findings]->cellActivated.connect([this](std::size_t r, std::size_t) { activateFinding(r); }));
    grids_[Errors] = &makeGrid(views_, "errorsTable", "errors", {
        {"Operation", 2}, {"Kind", 2}, {"Message", 7}});
    grids_[Contacts] = &makeGrid(views_, "contactsTable", "contacts", {
        {"Role", 2}, {"Name", 3}, {"Handle", 2}, {"Email", 4}, {"Phone", 3},
        {"Organization", 4}, {"Address", 4}, {"Public IDs", 3}});
    buildRaw();
}

void ResultWidget::buildStack()
{
    const auto ratio = SettingsStore().getDouble(splitterKey).value_or(0.625);
    auto& splitter = views_.emplace<Splitter>(Direction::Column, static_cast<float>(ratio));
    splitter.semanticId = "stackSplitter";
    splitter.accessibleName = "Stack details";
    keep(splitter.ratioChanged.connect([](float updated) {
        SettingsStore settings;
        settings.setDouble(splitterKey, updated);
        settings.flush();
    }));
    grids_[Stack] = &makeGrid(splitter, "stackTree", "stack", {
        {"Layer", 2}, {"Technology", 4}, {"Role", 4}, {"Confidence", 2}});
    auto& pane = splitter.emplace<FlexBox>(Direction::Column, 4, 8);
    detailTitle_ = &addText(pane, "stackDetailTitle", "Technology or network");
    detailTitle_->preferred.height = 34;
    detailSummary_ = &addText(pane, "stackDetailSummary", "Summary");
    detailSummary_->preferred.height = 76;
    evidence_ = &makeGrid(pane, "stackEvidenceTable", "stack-evidence", {
        {"Source", 2}, {"Subject", 3}, {"Field", 3}, {"Value", 7}});
    evidence_->preferred.height = 76;
    updateStackDetails();
}

void ResultWidget::buildResearch()
{
    auto& page = views_.emplace<FlexBox>(Direction::Column, 8, 8);
    page.semanticId = "researchPage";
    auto& note = page.emplace<Label>("Whodis creates these links locally. A service receives the domain or IP "
        "only when you explicitly open its link. Some services may require an account.");
    note.wordWrap = true;
    note.semanticId = "researchPrivacy";
    grids_[Research] = &makeGrid(page, "researchTree", "research", {{"Service", 3}, {"What it adds", 7}});
    auto& actions = page.emplace<FlexBox>(Direction::Row, 8);
    openResearch_ = &actions.emplace<Button>("Open selected");
    copyResearch_ = &actions.emplace<Button>("Copy link");
    openResearch_->semanticId = "openResearchButton";
    copyResearch_->semanticId = "copyResearchButton";
    openResearch_->states.enabled = copyResearch_->states.enabled = false;
    keep(openResearch_->clicked.connect([this] { openLink(researchUrl()); }));
    keep(copyResearch_->clicked.connect([this] {
        const auto link = researchUrl();
        if (!link.empty() && contextPtr())
            contextPtr()->copy(link);
    }));
    keep(grids_[Research]->cellActivated.connect([this](std::size_t r, std::size_t) {
        openLink(linkAt(*grids_[Research], r));
    }));
}

void ResultWidget::buildRaw()
{
    auto& page = views_.emplace<FlexBox>(Direction::Column, 4);
    page.semanticId = "rawPage";
    rawSource_ = &page.emplace<DynamicComboBox>();
    rawSource_->semanticId = "rawSource";
    rawSource_->accessibleName = "Raw source";
    rawText_ = &addText(page, "rawText", "Raw response");
    rawText_->monospace = true;
    rawText_->flexGrow = 1;
    keep(rawSource_->changed.connect([this](std::size_t) { rawText_->setText(currentRawSource()); }));
}

void ResultWidget::clearResult()
{
    item_.clear();
    pages_.active = 0;
    visibleTabs_.clear();
    while (tabs_.tabCount())
        tabs_.removeTab(tabs_.tabCount() - 1);
    findingEvidence_.visible = false;
    findingEvidence_.setText({});
    for (auto* grid : grids_)
        grid->setRows({});
    updateStackDetails();
    lastSelection_ = nullptr;
    populateRaw({});
    selectionAvailabilityChanged.emit();
}

void ResultWidget::setItem(const Object& item)
{
    clearResult();
    item_ = item;
    const auto& result = child(item_, "result");
    grids_[Overview]->setTreeRows(registrationRows(result, child(result, "query"), getStringOr(result, "retrieved_at")));
    grids_[DNS]->setRows(dnsRows({{"inventory", child(result, "dns")}}));
    grids_[Contacts]->setRows(contactRows(result));
    populateRaw(array(item_, "raw_sources"));
    showReport(Overview);
}

void ResultWidget::setReportItem(const Object& item)
{
    clearResult();
    item_ = item;
    const auto& report = child(item_, "report");
    const auto& registration = child(report, "registration");
    const auto& investigation = child(report, "investigation");
    const auto& dns = ReportView::reportDNS(report);
    grids_[Overview]->setTreeRows(overviewRows(report));
    populateStack(investigation);
    populateResearch(investigation);
    grids_[Related]->setRows(relatedRows(investigation));
    grids_[DNS]->setRows(dnsRows(dns));
    grids_[Compare]->setRows(comparisonRows(dns));
    grids_[Delegation]->setRows(delegationRows(report));
    grids_[Services]->setRows(serviceRows(report));
    grids_[Findings]->setRows(findingRows(report));
    grids_[Errors]->setRows(errorRows(report));
    grids_[Contacts]->setRows(contactRows(registration));
    populateRaw(array(item_, "raw_sources"));

    Tab initial = Overview;
    if (investigation.empty()) {
        if (grids_[Errors]->rowCount())
            initial = Errors;
        else if (grids_[Findings]->rowCount())
            initial = Findings;
        else if (dnsRowCount() && registration.empty())
            initial = DNS;
    }
    showReport(initial);
}

void ResultWidget::showReport(Tab initial)
{
    const auto& investigation = child(child(item_, "report"), "investigation");
    for (std::size_t i = 0; i < TabCount; ++i) {
        const bool populated = i == Raw ? rawSource_->count() != 0 : grids_[i]->rowCount() != 0;
        if (i == Overview || populated) {
            visibleTabs_.push_back(static_cast<Tab>(i));
            tabs_.addTab(tabNames[i], i == Related ? relatedTooltip(investigation) : "", false);
        }
    }
    pages_.active = 1;
    selectTab(initial);
}

bool ResultWidget::selectTab(Tab tab)
{
    const auto it = std::ranges::find(visibleTabs_, tab);
    if (it == visibleTabs_.end())
        return false;
    tabs_.select(it - visibleTabs_.begin());
    return true;
}

void ResultWidget::showDNSTab()
{
    selectTab(DNS);
}

std::string ResultWidget::activeTabName() const
{
    return tabs_.currentIndex() < visibleTabs_.size() ? tabNames[visibleTabs_[tabs_.currentIndex()]] : "";
}

Strings ResultWidget::visibleTabNames() const
{
    Strings names;
    for (const auto tab : visibleTabs_)
        names.emplace_back(tabNames[tab]);
    return names;
}

void ResultWidget::populateStack(const Object& investigation)
{
    auto& grid = *grids_[Stack];
    grid.setTreeRows(stackRows(investigation));
    for (std::size_t i = 0; i < grid.rowCount(); ++i) {
        if (grid.row(i).selectable) {
            grid.selectCell(i, 1);
            return;
        }
    }
}

void ResultWidget::updateStackDetails()
{
    auto data = selectedDetails(*grids_[Stack]);
    detailTitle_->setText(std::move(data.title));
    detailSummary_->setText(std::move(data.summary));
    evidence_->visible = !data.evidence.empty();
    evidence_->setRows(std::move(data.evidence));
}

void ResultWidget::setInvestigationLinkProviders(const Array& providers)
{
    purposes_.clear();
    for (const auto& value : providers) {
        const auto& provider = object(value);
        const auto label = getStringOr(provider, "label");
        if (!label.empty())
            purposes_[label] = getStringOr(provider, "purpose");
    }
}

void ResultWidget::populateResearch(const Object& investigation)
{
    Rows rows;
    const auto& security = child(investigation, "security_txt");
    if (!security.empty()) {
        rows.push_back(group("security.txt"));
        for (const auto& [key, value] : security)
            addValue(rows.back(), fieldLabel(key), details(value));
    }

    std::map<std::pair<std::string, std::string>, std::size_t> groups;
    const auto appendLinks = [&](const Array& links) {
        for (const auto& value : links) {
            const auto& link = object(value);
            const auto url = ExternalLinks::canonicalHttpsUrl(getStringOr(link, "url"));
            if (!url)
                continue;
            const auto type = getStringOr(link, "type");
            const auto target = getStringOr(link, "value");
            const auto [it, inserted] = groups.emplace(std::pair{type, target}, rows.size());
            if (inserted) {
                std::string prefix = "Domain";
                if (type == "ip")
                    prefix = target.find(':') == std::string::npos ? "IPv4" : "IPv6";
                rows.push_back(group(prefix + " — " + target, false));
            }
            const auto label = getStringOr(link, "label", "Research service");
            const auto purpose = purposes_.find(label);
            const auto description = purpose == purposes_.end() || purpose->second.empty()
                ? "Manual investigation pivot" : purpose->second;
            auto entry = row({label, description});
            entry.cells[0].userData = *url;
            entry.cells[0].tooltip = *url;
            entry.cells[1].tooltip = description + "\n" + *url;
            rows[it->second].children.push_back(std::move(entry));
        }
    };
    appendLinks(array(investigation, "links"));
    for (const auto& network : array(investigation, "networks"))
        appendLinks(array(object(network), "links"));
    grids_[Research]->setTreeRows(std::move(rows));
}

std::string ResultWidget::researchUrl() const
{
    const auto& grid = *grids_[Research];
    if (!grid.selectedCells().contains({grid.currentRow(), grid.currentCol()}))
        return {};
    return linkAt(grid, grid.currentRow());
}

void ResultWidget::openLink(const std::string& url)
{
    if (!url.empty())
        ExternalLinks::open(url, {OverlayStack::ancestor(*this), contextPtr()});
}

void ResultWidget::activateFinding(std::size_t index)
{
    if (index >= grids_[Findings]->rowCount())
        return;
    const auto& finding = object(grids_[Findings]->row(index).cells[0].userData);
    const auto section = toLowerAscii(getStringOr(finding, "id") + " " + joined(field(finding, "evidence_refs"))
                                      + " " + getStringOr(finding, "title"));
    static const std::pair<std::regex, Tab> routes[] = {
        {std::regex("delegation|glue|lame"), Delegation},
        {std::regex("compare|consensus"), Compare},
        {std::regex("security[_.]txt|research"), Research},
        {std::regex("related|ct[.]history|certificate.transparency"), Related},
        {std::regex("rpki|cloud|stack|investigation|fcrdns"), Stack},
        {std::regex("contact|abuse"), Contacts},
        {std::regex("mail|tls|http|web|spf|dmarc|reachability|service|smtp|remote"), Services},
        {std::regex("dnssec[.]|dnssec_hygiene"), Overview},
        {std::regex("dns|caa|nameserver"), DNS},
        {std::regex("network"), Stack}
    };
    auto destination = Overview;
    for (const auto& [pattern, tab] : routes) {
        if (std::ranges::find(visibleTabs_, tab) != visibleTabs_.end() && std::regex_search(section, pattern)) {
            destination = tab;
            break;
        }
    }
    auto text = ReportView::findingEvidence(finding);
    selectTab(destination);
    findingEvidence_.setText(std::move(text));
    findingEvidence_.visible = true;
}

void ResultWidget::populateRaw(const Array& sources)
{
    Strings labels, content;
    for (const auto& value : sources) {
        const auto& source = object(value);
        labels.push_back(toUpperAscii(getStringOr(source, "protocol")) + " — " + getStringOr(source, "endpoint"));
        content.push_back(getStringOr(source, "content"));
    }
    rawSource_->setOptions(std::move(labels), std::move(content));
    rawText_->setText(currentRawSource());
}

void ResultWidget::setRawSources(const Array& sources)
{
    item_["raw_sources"] = sources;
    item_["raw_omitted"] = false;
    populateRaw(sources);
    if (visibleTabs_.empty())
        return;
    if (sources.empty() && visibleTabs_.back() == Raw) {
        visibleTabs_.pop_back();
        tabs_.removeTab(tabs_.tabCount() - 1);
    } else if (!sources.empty() && visibleTabs_.back() != Raw) {
        visibleTabs_.push_back(Raw);
        tabs_.addTab(tabNames[Raw], {}, false);
    }
}

std::string ResultWidget::fullResultText() const
{
    return toPrettyJson(child(item_, item_.contains("report") ? "report" : "result"), 4) + "\n";
}

std::string ResultWidget::currentTarget() const { return getStringOr(item_, "input"); }
std::string ResultWidget::currentRawSource() const { return rawSource_->currentData(); }
bool ResultWidget::hasRawSource() const { return rawSource_->count() && !currentRawSource().empty(); }
int ResultWidget::dnsRowCount() const { return static_cast<int>(grids_[DNS]->rowCount()); }
int ResultWidget::relatedRowCount() const { return static_cast<int>(grids_[Related]->rowCount()); }

WrappedTextView* ResultWidget::focusedText() const
{
    if (visibleTabs_.empty())
        return nullptr;
    if (views_.active == Stack) {
        if (detailTitle_->states.focused)
            return detailTitle_;
        if (detailSummary_->states.focused)
            return detailSummary_;
    }
    if (views_.active == Raw && rawText_->states.focused)
        return rawText_;
    if (findingEvidence_.visible && findingEvidence_.states.focused)
        return &findingEvidence_;
    return nullptr;
}

DataGridView* ResultWidget::selectionGrid() const
{
    if (visibleTabs_.empty() || views_.active == Raw)
        return nullptr;
    auto* grid = grids_[views_.active];
    if (views_.active == Stack && evidence_->visible && !grid->states.focused
        && (evidence_->states.focused || (lastSelection_ == evidence_ && evidence_->hasSelection())))
        return evidence_;
    return grid;
}

bool ResultWidget::hasSelection() const
{
    if (auto* text = focusedText())
        return text == detailTitle_ || text == detailSummary_ ? !text->text().empty() : text->hasSelection();
    const auto* grid = selectionGrid();
    return grid && grid->hasSelection();
}

std::string ResultWidget::selectionText() const
{
    if (auto* text = focusedText())
        return text == detailTitle_ || text == detailSummary_ ? detailText(*text) : text->selectedText();
    const auto* grid = selectionGrid();
    return grid ? grid->selectedText() : "";
}

ResultWidget::MenuItem ResultWidget::copyAction(std::string label, std::string text)
{
    return {std::move(label), [weak = nuski::WeakRef(*this), text = std::move(text)] {
        weak.invoke([&](ResultWidget& widget) {
            if (auto* ctx = widget.contextPtr())
                ctx->copy(text);
        });
    }};
}

ResultWidget::Menu ResultWidget::pivotActions(const std::string& target)
{
    static constexpr std::pair<const char*, const char*> actions[] = {
        {"Lookup in New Tab", "registration"}, {"Inspect in New Tab", "inspect"},
        {"Diagnose in New Tab", "diagnose"}, {"Investigate in New Tab", "investigate"},
        {"DNS Query in New Tab", "dns.query"}
    };
    Menu items;
    for (const auto& [label, operation] : actions) {
        items.push_back({label, [weak = nuski::WeakRef(*this), target, op = std::string(operation)] {
            weak.invoke([&](ResultWidget& widget) { widget.pivotRequested.emit(target, op); });
        }});
    }
    return items;
}

ResultWidget::Menu ResultWidget::contextMenuItems(DataGridView& grid, std::size_t r, std::size_t c)
{
    if (r >= grid.rowCount() || c >= grid.columns().size() || !grid.row(r).selectable)
        return {};
    if (!grid.selectedCells().contains({r, c}))
        grid.selectCell(r, c);
    const auto& cells = grid.row(r).cells;
    if (c >= cells.size())
        return {};
    const auto& label = cells[0].text;
    Menu items;
    const auto weak = nuski::WeakRef(*this);
    if (&grid == grids_[Research]) {
        const auto url = linkAt(grid, r);
        if (!url.empty()) {
            items.push_back({"Open in Browser", [weak, url] {
                weak.invoke([&](ResultWidget& widget) { widget.openLink(url); });
            }});
            items.push_back(copyAction("Copy Link", url));
        }
    }
    if (&grid == grids_[Related] && !label.empty()) {
        items.push_back({"Investigate " + label, [weak, hostname = label] {
            weak.invoke([&](ResultWidget& widget) { widget.investigateRequested.emit(hostname); });
        }});
    }
    const bool handle = (&grid == grids_[Contacts] && c == 2)
        || (&grid == grids_[Overview] && c == 1 && label == "Handle");
    const bool asn = (&grid == grids_[Overview] && c == 1 && label == "ASN")
        || (&grid == evidence_ && c == 3 && cells[2].text == "Origin ASN")
        || (&grid == grids_[Related] && c == 7);
    const auto targets = ReportView::pivotTargets(cells[c].text, handle, asn);
    if (targets.size() == 1) {
        auto actions = pivotActions(targets.front());
        items.insert(items.end(), std::make_move_iterator(actions.begin()), std::make_move_iterator(actions.end()));
    } else if (!targets.empty()) {
        MenuItem chooser{"Pivot…"};
        for (const auto& target : targets)
            chooser.children.push_back({target, {}, pivotActions(target)});
        items.push_back(std::move(chooser));
    }
    auto text = grid.selectedText();
    if (!text.empty()) {
        if (!items.empty())
            items.emplace_back();
        items.push_back(copyAction(grid.selectedCells().size() > 1 ? "Copy Selection" : "Copy", std::move(text)));
    }
    return items;
}

void ResultWidget::showMenu(Menu items, RectF anchor)
{
    auto* overlays = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!overlays || !ctx || items.empty())
        return;
    auto menu = std::make_unique<PopupMenu>();
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (items[i].label.empty())
            menu->addSeparator();
        else
            menu->addItem(std::to_string(i), items[i].label);
    }
    menu->keep(menu->triggered.connect([weak = nuski::WeakRef(*this), items = std::move(items), anchor]
                                      (const std::string& key) {
        const auto& item = items.at(std::stoul(key));
        if (item.trigger)
            item.trigger();
        else if (!item.children.empty())
            weak.invoke([&](ResultWidget& widget) { widget.showMenu(item.children, anchor); });
    }));
    overlays->push(std::move(menu), *ctx, anchor);
}

bool ResultWidget::onPointer(const PointerButtonEvent& event, UiContext&)
{
    if (event.button != MouseButton::Right || !event.pressed || !pages_.active || views_.active != Stack)
        return false;
    for (const auto* text : {detailTitle_, detailSummary_}) {
        if (contains(text->bounds, event.x, event.y) && !text->text().empty()) {
            showMenu({copyAction("Copy", detailText(*text))}, {event.x, event.y, 1, 1});
            return true;
        }
    }
    return false;
}
