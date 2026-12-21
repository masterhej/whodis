#include "BatchTableModel.h"

#include "ReportFormat.h"

#include <algorithm>
#include <set>
#include <utility>

namespace {

using namespace JsonUtil;

const Object& child(const Object& parent, std::string_view key)
{
    static const Object empty;
    const auto* result = getObject(parent, key);
    return result ? *result : empty;
}

std::string expiration(const Object& info)
{
    const auto* events = getArray(info, "events");
    if (!events)
        return {};
    for (const auto& value : *events) {
        const auto* event = asObject(value);
        if (!event)
            continue;
        const auto action = toLowerAscii(getStringOr(*event, "action"));
        if (action == "expiration" || action == "expiry" || action == "expires")
            return getStringOr(*event, "date");
    }
    return {};
}

std::string recordTooltip(const Array& records)
{
    std::set<std::string> types;
    for (const auto& value : records) {
        if (const auto* record = asObject(value)) {
            auto type = toUpperAscii(getStringOr(*record, "type"));
            if (!type.empty())
                types.insert(std::move(type));
        }
    }
    if (types.empty())
        return {};
    return "Record types: " + joinStrings({types.begin(), types.end()}, ", ");
}

std::string errorMessages(const Array& errors)
{
    std::vector<std::string> messages;
    for (const auto& value : errors) {
        const auto* error = asObject(value);
        messages.push_back(error ? getStringOr(*error, "message") : "");
    }
    return joinStrings(messages, "; ");
}

} // namespace

BatchTableModel::Row BatchTableModel::makeRow(JsonUtil::Object item)
{
    Row row;
    row.item = std::move(item);
    const auto& report = child(row.item, "report");
    const auto& registration = child(report, "registration");
    const auto& info = child(registration, "object");
    const auto& dns = ReportView::reportDNS(report);
    row.cells[TargetColumn] = getStringOr(row.item, "input");
    row.cells[ExpirationColumn] = expiration(info);
    row.cells[RegistrarColumn] = getStringOr(info, "registrar");
    if (!dns.empty()) {
        const auto records = ReportView::operationRecords(dns);
        row.dnsCount = static_cast<int>(records.size());
        row.cells[DnsRecordsColumn] = std::to_string(row.dnsCount);
        row.tooltip = recordTooltip(records);
    }
    row.cells[StackColumn] = getStringOr(child(report, "investigation"), "summary");
    row.cells[ProtocolColumn] = toUpperAscii(getStringOr(child(registration, "route"), "protocol"));
    const auto* errors = getArray(report, "errors");
    if (errors && !errors->empty()) {
        row.cells[ErrorColumn] = errorMessages(*errors);
        row.status = hasPopulatedResults(report) ? PartialStatus : ErrorStatus;
        row.cells[StateColumn] = row.status == PartialStatus ? "Partial" : "Failed";
    } else {
        row.status = OkStatus;
        row.cells[StateColumn] = "Complete";
    }
    return row;
}

void BatchTableModel::setTargets(const std::vector<std::string>& targets)
{
    rows_.clear();
    rows_.reserve(targets.size());
    for (const auto& target : targets) {
        auto& row = rows_.emplace_back();
        row.item.emplace("input", target);
        row.cells[TargetColumn] = target;
        row.cells[StateColumn] = "Queued";
    }
    dirty_ = true;
}

void BatchTableModel::setItems(std::vector<JsonUtil::Object> items)
{
    rows_.clear();
    rows_.reserve(items.size());
    for (auto& item : items)
        rows_.push_back(makeRow(std::move(item)));
    dirty_ = true;
}

void BatchTableModel::setItem(int index, JsonUtil::Object item)
{
    if (index < 0 || index >= sourceRowCount())
        return;
    rows_[index] = makeRow(std::move(item));
    dirty_ = true;
}

void BatchTableModel::markPending(int index, std::string_view state)
{
    if (index < 0 || index >= sourceRowCount())
        return;
    auto& row = rows_[index];
    row.status = PendingStatus;
    row.cells[StateColumn] = state;
    const auto* errors = getArray(child(row.item, "report"), "errors");
    row.cells[ErrorColumn] = errors ? errorMessages(*errors) : "";
    dirty_ = true;
}

void BatchTableModel::settlePending(bool canceled, std::string_view error)
{
    for (auto& row : rows_) {
        if (row.status != PendingStatus)
            continue;
        row.status = ErrorStatus;
        row.cells[StateColumn] = canceled ? "Canceled" : "Failed";
        if (!error.empty())
            row.cells[ErrorColumn] = error;
        dirty_ = true;
    }
}

bool BatchTableModel::hasPopulatedResults(const JsonUtil::Object& report)
{
    return ReportView::hasPopulatedResults(report);
}

bool BatchTableModel::needsRawFetch(const JsonUtil::Object& item)
{
    const auto* sources = getArray(item, "raw_sources");
    return getBoolOr(item, "raw_omitted") && getBoolOr(item, "raw_available")
        && (!sources || sources->empty());
}

bool BatchTableModel::needsRawFetch(int index) const
{
    return needsRawFetch(itemAtSource(index));
}

void BatchTableModel::setRawSources(int index, JsonUtil::Array sources)
{
    if (index < 0 || index >= sourceRowCount())
        return;
    auto& item = rows_[index].item;
    item["raw_sources"] = std::move(sources);
    item["raw_omitted"] = false;
}

void BatchTableModel::setStatusFilter(int category)
{
    if (statusFilter_ == category)
        return;
    statusFilter_ = category;
    dirty_ = true;
}

void BatchTableModel::setSearchText(std::string_view text)
{
    auto search = ReportView::caseFold(trimAscii(text));
    if (search_ == search)
        return;
    search_ = std::move(search);
    dirty_ = true;
}

void BatchTableModel::setSort(int column, bool ascending)
{
    if (column < 0 || column >= ColumnCount)
        column = -1;
    if (sortColumn_ == column && ascending_ == ascending)
        return;
    sortColumn_ = column;
    ascending_ = ascending;
    dirty_ = true;
}

bool BatchTableModel::matches(const Row& row) const
{
    if (statusFilter_ >= 0 && row.status != statusFilter_)
        return false;
    if (search_.empty())
        return true;
    for (int column : {TargetColumn, RegistrarColumn, StackColumn}) {
        if (ReportView::caseFold(row.cells[column]).find(search_) != std::string::npos)
            return true;
    }
    return false;
}

void BatchTableModel::updateView() const
{
    // Coalesce streaming updates until the next read. Sorting never moves source items.
    if (!dirty_)
        return;
    visible_.clear();
    reverse_.assign(rows_.size(), -1);
    for (int index = 0; index < sourceRowCount(); ++index) {
        if (matches(rows_[index]))
            visible_.push_back(index);
    }
    if (sortColumn_ >= 0) {
        std::vector<std::string> keys;
        if (sortColumn_ != DnsRecordsColumn) {
            keys.resize(rows_.size());
            for (int index : visible_)
                keys[index] = ReportView::caseFold(rows_[index].cells[sortColumn_]);
        }
        std::stable_sort(visible_.begin(), visible_.end(), [&](int left, int right) {
            if (!ascending_)
                std::swap(left, right);
            if (sortColumn_ == DnsRecordsColumn)
                return rows_[left].dnsCount < rows_[right].dnsCount;
            return keys[left] < keys[right];
        });
    }
    for (std::size_t row = 0; row < visible_.size(); ++row)
        reverse_[visible_[row]] = static_cast<int>(row);
    dirty_ = false;
}

int BatchTableModel::sourceRowCount() const
{
    return static_cast<int>(rows_.size());
}

int BatchTableModel::visibleRowCount() const
{
    updateView();
    return static_cast<int>(visible_.size());
}

int BatchTableModel::sourceIndexForVisibleRow(int row) const
{
    return row >= 0 && row < visibleRowCount() ? visible_[row] : -1;
}

int BatchTableModel::visibleRowForSourceIndex(int index) const
{
    updateView();
    return index >= 0 && index < sourceRowCount() ? reverse_[index] : -1;
}

std::string_view BatchTableModel::headerText(int column)
{
    static constexpr std::string_view labels[ColumnCount]{
        "Target", "State", "Expiration", "Registrar", "DNS Records", "Stack", "Protocol", "Error"
    };
    return column >= 0 && column < ColumnCount ? labels[column] : std::string_view{};
}

std::string_view BatchTableModel::cellText(int visibleRow, int column) const
{
    const int index = sourceIndexForVisibleRow(visibleRow);
    if (index < 0 || column < 0 || column >= ColumnCount)
        return {};
    return rows_[index].cells[column];
}

std::string_view BatchTableModel::cellTooltip(int visibleRow, int column) const
{
    const int index = sourceIndexForVisibleRow(visibleRow);
    if (index < 0 || column != DnsRecordsColumn)
        return {};
    return rows_[index].tooltip;
}

const JsonUtil::Object& BatchTableModel::itemAtSource(int index) const
{
    static const JsonUtil::Object empty;
    return index >= 0 && index < sourceRowCount() ? rows_[index].item : empty;
}

int BatchTableModel::count(StatusCategory status) const
{
    return static_cast<int>(std::ranges::count(rows_, status, &Row::status));
}

int BatchTableModel::errorCount() const
{
    return count(ErrorStatus);
}

int BatchTableModel::partialCount() const
{
    return count(PartialStatus);
}

int BatchTableModel::pendingCount() const
{
    return count(PendingStatus);
}
