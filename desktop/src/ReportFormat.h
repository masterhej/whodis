#pragma once

#include "JsonUtil.h"

#include <array>
#include <utility>

namespace ReportView {

using JsonValue = JsonUtil::Value;
using JsonObject = JsonUtil::Object;
using JsonArray = JsonUtil::Array;
using Event = std::pair<std::string, std::string>;

std::string fieldLabel(std::string_view key);
std::string details(const JsonValue& value);
std::string joined(const JsonValue& value);
std::string byteCount(std::int64_t value);
std::string yesNo(bool value);
std::string technologyGroupKey(const JsonObject& component);
std::string technologyGroupLabel(std::string_view key);
std::string findingEvidence(const JsonObject& finding);
std::vector<Event> consolidatedEvents(const JsonArray& events);

// Borrowed from the report, falling back to diagnosis.dns.
const JsonObject& reportDNS(const JsonObject& report);
JsonArray operationRecords(const JsonObject& dns);
JsonArray findings(const JsonObject& report);
bool hasPopulatedResults(const JsonObject& report);

std::string comparisonQueryKey(const JsonObject& value);
std::string comparisonKey(const JsonObject& value);
std::string comparisonDetails(const JsonObject& message);
std::string differenceDetails(const JsonObject& difference);

struct CompareSection {
    std::string label;
    std::string left;
    std::string right;
    bool different;
};

std::array<CompareSection, 9> compareSections(const JsonObject& leftItem, const JsonObject& rightItem);

std::string caseFold(std::string_view text);
bool isIpAddress(std::string_view token);
bool isPivotTarget(std::string_view token);
std::string pivotToken(std::string_view token);
std::vector<std::string> pivotTargets(std::string_view text, bool handle = false, bool asn = false);

} // namespace ReportView
