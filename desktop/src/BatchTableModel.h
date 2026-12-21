#pragma once

#include "JsonUtil.h"

#include <array>

class BatchTableModel final {
public:
    enum Column {
        TargetColumn = 0,
        StateColumn,
        ExpirationColumn,
        RegistrarColumn,
        DnsRecordsColumn,
        StackColumn,
        ProtocolColumn,
        ErrorColumn,
        ColumnCount
    };

    enum StatusCategory {
        PendingStatus = 0,
        OkStatus,
        PartialStatus,
        ErrorStatus
    };

    void setTargets(const std::vector<std::string>& targets);
    void setItems(std::vector<JsonUtil::Object> items);
    void setItem(int index, JsonUtil::Object item);
    void markPending(int index, std::string_view state = "Queued for retry");
    void settlePending(bool canceled, std::string_view error);
    static bool hasPopulatedResults(const JsonUtil::Object& report);
    static bool needsRawFetch(const JsonUtil::Object& item);
    bool needsRawFetch(int index) const;
    void setRawSources(int index, JsonUtil::Array sources);

    void setStatusFilter(int category);
    void setSearchText(std::string_view text);
    void setSort(int column, bool ascending = true);

    int sourceRowCount() const;
    int visibleRowCount() const;
    // Both mappings return -1 for missing or filtered rows.
    int sourceIndexForVisibleRow(int row) const;
    int visibleRowForSourceIndex(int index) const;
    static std::string_view headerText(int column);
    std::string_view cellText(int visibleRow, int column) const;
    std::string_view cellTooltip(int visibleRow, int column) const;
    const JsonUtil::Object& itemAtSource(int index) const;
    int errorCount() const;
    int partialCount() const;
    int pendingCount() const;

private:
    struct Row {
        JsonUtil::Object item;
        std::array<std::string, ColumnCount> cells;
        std::string tooltip;
        int dnsCount = -1;
        StatusCategory status = PendingStatus;
    };

    static Row makeRow(JsonUtil::Object item);
    bool matches(const Row& row) const;
    void updateView() const;
    int count(StatusCategory status) const;

    std::vector<Row> rows_;
    std::string search_;
    int statusFilter_ = -1;
    int sortColumn_ = -1;
    bool ascending_ = true;
    mutable bool dirty_ = true;
    mutable std::vector<int> visible_;
    mutable std::vector<int> reverse_;
};
