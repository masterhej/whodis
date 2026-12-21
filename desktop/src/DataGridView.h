#pragma once

#include "JsonUtil.h"

#include <deque>
#include <set>
#include <utility>

#include <nuski/ui/data_views.h>
#include <nuski/ui/scroll_area.h>

class DataGridView final : public nuski::ui::ScrollArea {
public:
    struct ColumnConfig {
        std::string title;
        int weight = 1;
        float width = 0;
        float minWidth = 56;
        bool sortable = false;
        bool numeric = false;
    };
    struct Cell {
        std::string text;
        std::string tooltip{};
        std::optional<nuski::Color> background{};
        bool bold = false;
        std::optional<std::int64_t> sortInt{};
        JsonUtil::Value userData{};
    };
    struct Row {
        std::vector<Cell> cells;
        std::size_t depth = 0;
        bool isGroup = false;
        bool expanded = true;
        bool selectable = true;
        bool checkable = false;
        bool checked = false;
        std::vector<Row> children{};
    };
    enum class SelectionMode { ItemsExtended, RowsSingle };
    using Position = std::pair<std::size_t, std::size_t>;
    static constexpr auto none = std::string::npos;
    static constexpr float headerHeight = 34;

    explicit DataGridView(std::vector<ColumnConfig> columns = {});
    ~DataGridView() override;
    void setColumns(std::vector<ColumnConfig> columns);
    const auto& columns() const { return columns_; }
    void configurePersistence(std::string settingsKey, std::vector<int> widthWeights);
    void setColumnWidth(std::size_t column, float width);
    bool saveWidths();

    void setRows(std::vector<Row> rows);
    void setTreeRows(std::vector<Row> rows);
    void appendRow(Row row);
    std::size_t rowCount() const { return visibleRows_.size(); }
    const Row& row(std::size_t index) const { return *visibleRows_.at(index); }
    float rowHeight(std::size_t index) const;
    Position visibleRowRange() const;
    void setExpanded(std::size_t index, bool expanded);
    void setExternalSort(bool enabled) { externalSort_ = enabled; }
    void sortByColumn(std::size_t column, nuski::ui::SortOrder order);

    void setSelectionMode(SelectionMode mode);
    void selectCell(std::size_t row, std::size_t col, std::uint8_t mods = 0);
    void selectRow(std::size_t row);
    void clearSelection();
    bool hasSelection() const { return !selection_.empty(); }
    std::size_t currentRow() const { return current_.first; }
    std::size_t currentCol() const { return current_.second; }
    const auto& selectedCells() const { return selection_; }
    std::string selectedText() const;

    nuski::Signal<> selectionChanged, columnWidthsChanged;
    nuski::Signal<std::size_t, std::size_t> cellActivated;
    nuski::Signal<std::size_t, nuski::ui::SortOrder> sortChanged;
    nuski::Signal<std::size_t, std::size_t, float, float> contextMenuRequested;
    nuski::Signal<std::size_t, bool> checkToggled;

    nuski::gfx::SizeF measure(float, float) override;
    void arrange(nuski::gfx::RectF) override;
    void paint(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    bool onPointer(const nuski::window::PointerButtonEvent&, nuski::ui::UiContext&) override;
    bool onMove(const nuski::window::PointerMoveEvent&, nuski::ui::UiContext&) override;
    bool onKey(const nuski::window::KeyEvent&, nuski::ui::UiContext&) override;
    void onCancel() override;
    nuski::window::CursorShape cursorShape() const override;

private:
    using Context = nuski::ui::UiContext;
    using Painter = nuski::gfx::Painter;
    using Rect = nuski::gfx::RectF;
    using Key = nuski::window::Key;
    using Click = nuski::window::PointerButtonEvent;
    void replaceRows(std::vector<Row>, bool tree);
    void flatten(Row&, std::size_t depth);
    void rebuildRows();
    void toggleCheck(std::size_t);
    void applyWeights(float width);
    void rebuildColumns();
    bool restoreWidths();
    void scheduleSave();
    void cancelSave();
    float contentWidth(float, float) override;
    float contentHeight(float, float) override;
    void ensureLayout(Context&);
    float measureRow(Context&, const Row&);
    float visibleWidth() const;
    float bodyHeight() const;
    std::size_t rowAt(float y) const;
    std::size_t dividerAt(float x) const;
    std::size_t columnAt(float x) const;
    void paintHeader(Painter&, Context&, std::size_t, Rect);
    void paintCell(Painter&, Context&, Position, Rect);
    void paintControls(Painter&, Context&, const Row&, Rect, nuski::Color);
    bool clickHeader(const Click&);
    bool clickBody(const Click&, Position);
    void selectRange(Position first, Position last);
    void reveal(Position);
    bool navigate(Key, std::uint8_t);

    std::vector<ColumnConfig> columns_;
    std::vector<float> x_{0}, y_{0};
    std::deque<Row> roots_; // Appending keeps pointers into existing rows stable.
    std::vector<Row*> visibleRows_;
    std::vector<std::vector<nuski::gfx::ParagraphLayout>> layouts_;
    float scale_ = 0;
    std::uint64_t fontRevision_ = 0;
    std::string settingsKey_;
    nuski::WeakRef<Context> saveContext_;
    nuski::EventLoop::TimerId saveTimer_ = 0;
    bool weighted_ = false, externalSort_ = false;
    std::size_t sortColumn_ = none, resizing_ = none, divider_ = none;
    nuski::ui::SortOrder sortOrder_ = nuski::ui::SortOrder::None;
    float dragX_ = 0, dragWidth_ = 0;
    SelectionMode mode_ = SelectionMode::ItemsExtended;
    Position current_{none, none}, anchor_{none, none};
    std::set<Position> selection_;
};
