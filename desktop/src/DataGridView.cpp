#include "DataGridView.h"
#include "SettingsStore.h"

#include <algorithm>
#include <cmath>
#include <iterator>

using namespace nuski::ui;
using namespace nuski::window;

namespace {
using Row = DataGridView::Row;
using Cell = DataGridView::Cell;

const Cell& cellAt(const Row& row, std::size_t col)
{
    static const Cell empty{};
    return col < row.cells.size() ? row.cells[col] : empty;
}

bool group(const Row& row)
{
    return row.isGroup || !row.children.empty();
}

constexpr float controlSize = 20;
float controlsLeft(const Row& row)
{
    return 3 + row.depth * 16.f;
}

float indent(const Row& row)
{
    return row.depth * 16.f + controlSize * (group(row) + row.checkable);
}

std::size_t indexAt(const std::vector<float>& offsets, float pos)
{
    if (pos < 0 || pos >= offsets.back())
        return DataGridView::none;
    return std::upper_bound(offsets.begin(), offsets.end(), pos) - offsets.begin() - 1;
}

struct RowLess {
    std::size_t col;
    bool numeric;
    bool descending;

    bool operator()(const Row& left, const Row& right) const
    {
        const auto& a = cellAt(descending ? right : left, col);
        const auto& b = cellAt(descending ? left : right, col);
        if (numeric && (a.sortInt || b.sortInt))
            return a.sortInt < b.sortInt;
        return JsonUtil::toLowerAscii(a.text) < JsonUtil::toLowerAscii(b.text);
    }
};

template<class Rows>
void sortRows(Rows& rows, RowLess less)
{
    std::stable_sort(rows.begin(), rows.end(), less);
    for (auto& row : rows) {
        if (!row.children.empty())
            sortRows(row.children, less);
    }
}

float revealed(float start, float end, float offset, float extent)
{
    if (start < offset || end - start >= extent)
        return start;
    return std::max(offset, end - extent);
}
} // namespace

DataGridView::DataGridView(std::vector<ColumnConfig> columns)
{
    role = SemanticRole::Table;
    accessibleName = "Data grid";
    states.focusable = true;
    horizontalPolicy = ScrollPolicy::Auto;
    setColumns(std::move(columns));
}

DataGridView::~DataGridView()
{
    if (saveTimer_)
        saveWidths();
}

void DataGridView::setColumns(std::vector<ColumnConfig> columns)
{
    onCancel();
    if (saveTimer_)
        saveWidths();
    columns_ = std::move(columns);
    for (auto& col : columns_) {
        col.minWidth = std::max(56.f, col.minWidth);
        col.weight = std::max(1, col.weight);
    }
    sortColumn_ = none;
    sortOrder_ = SortOrder::None;
    weighted_ = std::any_of(columns_.begin(), columns_.end(), [](auto& c) { return c.width <= 0; });
    if (!settingsKey_.empty() && restoreWidths())
        weighted_ = false;
    if (weighted_) {
        float total = 0, available = std::max(720.f, bounds.width);
        for (const auto& col : columns_) {
            if (col.width <= 0)
                total += col.weight;
            else
                available -= std::max(col.minWidth, col.width);
        }
        for (auto& col : columns_) {
            if (col.width <= 0)
                col.width = available * col.weight / total;
            else
                weighted_ = false;
        }
    }
    rebuildColumns();
    clearSelection();
}

void DataGridView::configurePersistence(std::string key, std::vector<int> weights)
{
    if (saveTimer_)
        saveWidths();
    settingsKey_ = std::move(key);
    if (weights.size() == columns_.size()) {
        for (std::size_t i = 0; i < columns_.size(); ++i)
            columns_[i].weight = std::max(1, weights[i]);
    }
    weighted_ = !restoreWidths();
    if (weighted_)
        applyWeights(bounds.width);
    else
        rebuildColumns();
}

bool DataGridView::restoreWidths()
{
    if (settingsKey_.empty())
        return false;
    SettingsStore settings;
    if (settings.getInt64(settingsKey_ + "/columns") != static_cast<std::int64_t>(columns_.size()))
        return false;
    auto saved = settings.getValue(settingsKey_ + "/widths");
    const auto* widths = saved ? JsonUtil::asArray(*saved) : nullptr;
    if (!widths || widths->size() != columns_.size())
        return false;
    std::vector<float> restored;
    for (const auto& width : *widths) {
        const double w = JsonUtil::asNumber(width).value_or(0);
        if (!(w > 0 && w <= std::numeric_limits<float>::max()))
            return false;
        restored.push_back(static_cast<float>(w));
    }
    for (std::size_t i = 0; i < restored.size(); ++i)
        columns_[i].width = restored[i];
    return true;
}

bool DataGridView::saveWidths()
{
    cancelSave();
    if (settingsKey_.empty())
        return false;
    JsonUtil::Array widths;
    for (const auto& col : columns_)
        widths.emplace_back(static_cast<double>(col.width));
    SettingsStore settings;
    settings.setInt64(settingsKey_ + "/columns", columns_.size());
    settings.setValue(settingsKey_ + "/widths", JsonUtil::Value(std::move(widths)));
    return settings.flush();
}

void DataGridView::cancelSave()
{
    if (const auto timer = std::exchange(saveTimer_, 0)) {
        saveContext_.invoke([timer](Context& ctx) {
            if (ctx.loop)
                ctx.loop->cancelTimer(timer);
        });
    }
}

void DataGridView::scheduleSave()
{
    if (settingsKey_.empty())
        return;
    auto* loop = contextPtr() ? contextPtr()->loop : nullptr;
    if (!loop) {
        saveWidths();
        return;
    }
    cancelSave();
    saveContext_ = context();
    saveTimer_ = loop->addTimer(75, false, [weak = nuski::WeakRef(*this)] {
        weak.invoke([](DataGridView& grid) {
            grid.saveTimer_ = 0;
            grid.saveWidths();
        });
    });
}

void DataGridView::applyWeights(float width)
{
    float total = 0;
    for (const auto& col : columns_)
        total += col.weight;
    bool changed = x_.size() != columns_.size() + 1;
    for (auto& col : columns_) {
        const float w = std::max(col.minWidth, std::max(width, 720.f) * col.weight / total);
        changed |= w != col.width;
        col.width = w;
    }
    if (changed)
        rebuildColumns();
}

void DataGridView::rebuildColumns()
{
    x_.resize(1);
    for (auto& col : columns_) {
        col.width = std::max(col.minWidth, col.width);
        x_.push_back(x_.back() + col.width);
    }
    y_.resize(1);
    layouts_.clear();
}

void DataGridView::setColumnWidth(std::size_t col, float width)
{
    if (col >= columns_.size() || !std::isfinite(width))
        return;
    auto& config = columns_[col];
    width = std::max(width, config.minWidth);
    if (config.width == width)
        return;
    weighted_ = false;
    config.width = width;
    rebuildColumns();
    scheduleSave();
    columnWidthsChanged.emit();
}

void DataGridView::setRows(std::vector<Row> rows)
{
    replaceRows(std::move(rows), false);
}

void DataGridView::setTreeRows(std::vector<Row> rows)
{
    replaceRows(std::move(rows), true);
}

void DataGridView::replaceRows(std::vector<Row> rows, bool tree)
{
    role = tree ? SemanticRole::Tree : SemanticRole::Table;
    roots_.assign(std::make_move_iterator(rows.begin()), std::make_move_iterator(rows.end()));
    rebuildRows();
    scrollTo(0);
    clearSelection();
}

void DataGridView::appendRow(Row row)
{
    roots_.push_back(std::move(row));
    flatten(roots_.back(), 0);
}

void DataGridView::flatten(Row& row, std::size_t depth)
{
    visibleRows_.push_back(&row);
    if (role != SemanticRole::Tree)
        return;
    row.depth = depth;
    if (row.expanded) {
        for (auto& child : row.children)
            flatten(child, depth + 1);
    }
}

void DataGridView::rebuildRows()
{
    visibleRows_.clear();
    for (auto& row : roots_)
        flatten(row, 0);
    layouts_.clear();
    y_.resize(1);
}

void DataGridView::setExpanded(std::size_t index, bool expanded)
{
    if (role != SemanticRole::Tree || index >= rowCount() || !group(row(index))
        || row(index).expanded == expanded)
        return;
    visibleRows_[index]->expanded = expanded;
    rebuildRows();
    if (currentRow() == index && hasSelection())
        selectCell(index, currentCol());
    else
        clearSelection();
}

void DataGridView::toggleCheck(std::size_t index)
{
    auto& item = *visibleRows_[index];
    item.checked = !item.checked;
    checkToggled.emit(index, item.checked);
}

void DataGridView::sortByColumn(std::size_t col, SortOrder order)
{
    if (col >= columns_.size())
        return;
    sortColumn_ = col;
    sortOrder_ = order;
    if (!externalSort_ && order != SortOrder::None) {
        sortRows(roots_, {col, columns_[col].numeric, order == SortOrder::Descending});
        rebuildRows();
        clearSelection();
    }
    sortChanged.emit(col, order);
}

SizeF DataGridView::measure(float, float)
{
    // Weighted columns get their final widths in arrange, before contentHeight.
    if (auto* ctx = contextPtr(); ctx && !weighted_)
        ensureLayout(*ctx);
    return sized({480, 240});
}

void DataGridView::arrange(Rect box)
{
    if (weighted_)
        applyWeights(box.width);
    ScrollArea::arrange(box);
}

float DataGridView::contentWidth(float, float)
{
    return x_.back();
}

float DataGridView::contentHeight(float, float)
{
    if (auto* ctx = contextPtr())
        ensureLayout(*ctx);
    return headerHeight + y_.back();
}

void DataGridView::ensureLayout(Context& ctx)
{
    if (scale_ != ctx.scale || fontRevision_ != ctx.glyphs.fonts.revision()) {
        scale_ = ctx.scale;
        fontRevision_ = ctx.glyphs.fonts.revision();
        layouts_.clear();
        y_.resize(1);
    }
    // The measured prefix stays valid across appends. Replacements, reordering
    // and width changes discard it once, without measuring during mutation.
    while (layouts_.size() < rowCount()) {
        const float h = measureRow(ctx, row(layouts_.size()));
        y_.push_back(y_.back() + h);
    }
}

float DataGridView::measureRow(Context& ctx, const Row& item)
{
    float height = 20;
    auto& cells = layouts_.emplace_back(columns_.size());
    for (std::size_t c = 0; c < cells.size(); ++c) {
        const auto& cell = cellAt(item, c);
        const float width = columns_[c].width - (c == 0 ? indent(item) : 0);
        cells[c] = ctx.wrapText(cell.text, 14, std::max(24.f, width - 14));
        height = std::max(height, static_cast<float>(cells[c].height / ctx.scale));
    }
    return std::ceil(height) + 8;
}

float DataGridView::rowHeight(std::size_t i) const
{
    return i < layouts_.size() ? y_[i + 1] - y_[i] : 0;
}

float DataGridView::visibleWidth() const
{
    return std::max(0.f, bounds.width - (maximum() > 0 ? gutter : 0));
}

float DataGridView::bodyHeight() const
{
    return std::max(0.f, bounds.height - headerHeight - (maximumX() > 0 ? gutter : 0));
}

DataGridView::Position DataGridView::visibleRowRange() const
{
    const auto first = indexAt(y_, offset());
    if (first == none)
        return {0, 0};
    auto end = std::lower_bound(y_.begin(), y_.end(), offset() + bodyHeight());
    return {first, std::min(layouts_.size(), static_cast<std::size_t>(end - y_.begin()))};
}

std::size_t DataGridView::rowAt(float y) const
{
    const float local = y - bounds.y - headerHeight;
    return local < 0 || local >= bodyHeight() ? none : indexAt(y_, local + offset());
}

std::size_t DataGridView::columnAt(float x) const
{
    if (x < bounds.x || x >= bounds.x + visibleWidth())
        return none;
    return indexAt(x_, x - bounds.x + offsetX());
}

std::size_t DataGridView::dividerAt(float x) const
{
    if (x < bounds.x || x >= bounds.x + visibleWidth())
        return none;
    const float local = x - bounds.x + offsetX();
    auto divider = std::lower_bound(x_.begin() + 1, x_.end(), local - 5);
    return divider != x_.end() && *divider <= local + 5 ? divider - x_.begin() - 1 : none;
}

void DataGridView::paint(Painter& p, Context& ctx)
{
    ensureLayout(ctx);
    ctx.fill(p, bounds, ctx.theme.surface);
    const auto [first, end] = visibleRowRange();
    const Rect header{bounds.x, bounds.y, visibleWidth(), std::min(headerHeight, bounds.height)};
    const Rect body{bounds.x, header.bottom(), header.width, bodyHeight()};
    const auto firstColumn = indexAt(x_, offsetX());
    const float origin = bounds.x - offsetX();
    p.pushClip(ctx.physical(header));
    ctx.fill(p, header, ctx.theme.surfaceRaised);
    auto endColumn = firstColumn;
    while (endColumn < columns_.size() && origin + x_[endColumn] < header.right()) {
        paintHeader(p, ctx, endColumn, {origin + x_[endColumn], header.y,
                                       columns_[endColumn].width, header.height});
        ++endColumn;
    }
    p.popClip();
    p.pushClip(ctx.physical(body));
    for (auto c = firstColumn; c < endColumn; ++c) {
        const float left = origin + x_[c];
        for (auto r = first; r < end; ++r) {
            Rect cell{left, body.y + y_[r] - offset(), columns_[c].width, rowHeight(r)};
            paintCell(p, ctx, {r, c}, cell);
        }
    }
    p.popClip();
}

void DataGridView::paintHeader(Painter& p, Context& ctx, std::size_t c, Rect box)
{
    std::string title = columns_[c].title;
    if (sortColumn_ == c && sortOrder_ != SortOrder::None)
        title += sortOrder_ == SortOrder::Ascending ? " ▲" : " ▼";
    p.pushClip(ctx.physical(box));
    ctx.text(p, inset(box, 7, 0), title, ctx.theme.text);
    if (box.height > 10)
        ctx.fill(p, {box.right() - 1, box.y + 5, 1, box.height - 10}, ctx.theme.borderStrong);
    p.popClip();
}

void DataGridView::paintControls(Painter& p, Context& ctx, const Row& item, Rect box, nuski::Color ink)
{
    Rect slot{box.x + controlsLeft(item), box.y, controlSize, box.height};
    if (group(item)) {
        ctx.text(p, slot, item.expanded ? "▼" : "▶", ink, 12, true);
        slot.x += controlSize;
    }
    if (item.checkable) {
        Rect square{slot.x + 3, slot.y + (slot.height - 14) / 2, 14, 14};
        ctx.outline(p, square, ink, 2);
        if (item.checked)
            ctx.fill(p, inset(square, 3, 3), ink, 1);
    }
}

void DataGridView::paintCell(Painter& p, Context& ctx, Position pos, Rect box)
{
    const auto [r, c] = pos;
    const auto& item = row(r);
    const auto& cell = cellAt(item, c);
    const bool selected = selection_.contains(pos);
    const auto bg = selected ? ctx.theme.selection : cell.background.value_or(ctx.theme.surface);
    const auto effectiveBg = bg.a < 255 ? nuski::blend(bg, ctx.theme.surface) : bg;
    const auto ink = nuski::ensureContrast(selected ? ctx.theme.onSelection : ctx.theme.text, effectiveBg);
    if (selected || cell.background)
        ctx.fill(p, box, bg);
    ctx.fill(p, {box.x, box.bottom() - 1, box.width, 1}, ctx.theme.divider);
    p.pushClip(ctx.physical(box));
    if (c == 0)
        paintControls(p, ctx, item, box, ink);
    const auto& layout = layouts_[r][c];
    const float left = box.x + 7 + (c == 0 ? indent(item) : 0);
    // Keep the sanitized runs and their vertical metrics in physical pixels.
    double top = box.y * ctx.scale + (box.height * ctx.scale - layout.height) / 2;
    for (const auto& line : layout.lines) {
        if (top >= bounds.bottom() * ctx.scale)
            break;
        if (top + layout.lineHeight > (bounds.y + headerHeight) * ctx.scale) {
            const float baseline = static_cast<float>(top + line.ascent);
            ctx.glyphs.draw(p, line.run, left * ctx.scale, baseline, 14 * ctx.scale, ink);
            if (cell.bold)
                ctx.glyphs.draw(p, line.run, (left + 0.6f) * ctx.scale, baseline, 14 * ctx.scale, ink);
        }
        top += layout.lineHeight;
    }
    p.popClip();
}

void DataGridView::setSelectionMode(SelectionMode mode)
{
    if (mode != mode_) {
        mode_ = mode;
        clearSelection();
    }
}

void DataGridView::clearSelection()
{
    const bool changed = hasSelection();
    current_ = anchor_ = {none, none};
    selection_.clear();
    if (changed)
        selectionChanged.emit();
}

void DataGridView::selectRange(Position first, Position last)
{
    for (auto r = std::min(first.first, last.first); r <= std::max(first.first, last.first); ++r) {
        if (!row(r).selectable)
            continue;
        for (auto c = std::min(first.second, last.second); c <= std::max(first.second, last.second); ++c)
            selection_.emplace(r, c);
    }
}

void DataGridView::selectRow(std::size_t r)
{
    if (r >= rowCount() || columns_.empty() || !row(r).selectable)
        return;
    current_ = anchor_ = {r, 0};
    selection_.clear();
    selectRange(current_, {r, columns_.size() - 1});
    selectionChanged.emit();
}

void DataGridView::selectCell(std::size_t r, std::size_t c, std::uint8_t mods)
{
    if (r >= rowCount() || c >= columns_.size() || !row(r).selectable)
        return;
    current_ = {r, c};
    const bool extend = (mods & ModShift) && anchor_.first != none;
    const bool toggle = mods & (ModCtrl | ModSuper);
    if (mode_ == SelectionMode::RowsSingle) {
        selection_.clear();
        selectRange({r, 0}, {r, columns_.size() - 1});
    } else if (extend) {
        if (!toggle)
            selection_.clear();
        selectRange(anchor_, current_);
    } else {
        if (!toggle)
            selection_.clear();
        if (!selection_.erase(current_))
            selection_.insert(current_);
    }
    if (!extend)
        anchor_ = current_;
    selectionChanged.emit();
}

std::string DataGridView::selectedText() const
{
    std::string result;
    std::size_t previous = none;
    for (auto [r, c] : selection_) {
        if (previous != none)
            result += previous == r ? '\t' : '\n';
        const auto& text = cellAt(row(r), c).text;
        if (selection_.size() == 1)
            return text;
        for (char ch : text)
            result += (ch == '\t' || ch == '\n' || ch == '\r') ? ' ' : ch;
        previous = r;
    }
    return result;
}

bool DataGridView::clickHeader(const Click& e)
{
    if (e.button != MouseButton::Left)
        return false;
    resizing_ = dividerAt(e.x);
    if (resizing_ != none) {
        dragX_ = e.x;
        dragWidth_ = columns_[resizing_].width;
        return true;
    }
    const auto c = columnAt(e.x);
    if (c == none || !columns_[c].sortable)
        return false;
    const bool ascending = c == sortColumn_ && sortOrder_ == SortOrder::Ascending;
    sortByColumn(c, ascending ? SortOrder::Descending : SortOrder::Ascending);
    return true;
}

bool DataGridView::clickBody(const Click& e, Position pos)
{
    const auto [r, c] = pos;
    if (r == none || c == none)
        return false;
    if (e.button == MouseButton::Right) {
        if (!selection_.contains(pos))
            selectCell(r, c);
        contextMenuRequested.emit(r, c, e.x, e.y);
        return true;
    }
    if (e.button != MouseButton::Left)
        return false;
    const auto& item = row(r);
    float x = e.x - bounds.x + offsetX() - controlsLeft(item);
    if (!c && group(item)) {
        if (x >= 0 && x < controlSize) {
            setExpanded(r, !item.expanded);
            return true;
        }
        x -= controlSize;
    }
    if (!c && item.checkable && x >= 0 && x < controlSize) {
        toggleCheck(r);
        return true;
    }
    if (!item.selectable)
        return false;
    selectCell(r, c, e.mods);
    if (e.clickCount == 2)
        cellActivated.emit(r, c);
    return true;
}

bool DataGridView::onPointer(const Click& e, Context& ctx)
{
    if (resizing_ != none) {
        if (!e.pressed && e.button == MouseButton::Left)
            resizing_ = none;
        return true;
    }
    ensureLayout(ctx);
    if (ScrollArea::onPointer(e, ctx))
        return true;
    if (!e.pressed || e.y < bounds.y || e.y >= bounds.bottom())
        return false;
    if (e.y < bounds.y + headerHeight)
        return clickHeader(e);
    return clickBody(e, {rowAt(e.y), columnAt(e.x)});
}

bool DataGridView::onMove(const PointerMoveEvent& e, Context& ctx)
{
    if (resizing_ != none) {
        setColumnWidth(resizing_, dragWidth_ + e.x - dragX_);
        return true;
    }
    ensureLayout(ctx);
    const float headerBottom = bounds.y + std::min(headerHeight, bounds.height);
    divider_ = e.y >= bounds.y && e.y < headerBottom ? dividerAt(e.x) : none;
    const auto r = rowAt(e.y);
    const auto c = columnAt(e.x);
    tooltip = r < rowCount() && c != none ? cellAt(row(r), c).tooltip : "";
    return ScrollArea::onMove(e, ctx);
}

CursorShape DataGridView::cursorShape() const
{
    return resizing_ != none || divider_ != none ? CursorShape::ResizeEW : CursorShape::Default;
}

void DataGridView::onCancel()
{
    resizing_ = divider_ = none;
    ScrollArea::onCancel();
}

void DataGridView::reveal(Position pos)
{
    const auto [r, c] = pos;
    if (r < layouts_.size())
        scrollTo(revealed(y_[r], y_[r + 1], offset(), bodyHeight()));
    scrollToX(revealed(x_[c], x_[c + 1], offsetX(), visibleWidth()));
}

bool DataGridView::navigate(Key key, std::uint8_t mods)
{
    const bool initial = currentRow() == none;
    auto [r, c] = initial ? Position{0, 0} : current_;
    const auto last = rowCount() - 1;
    bool backwards = false;
    switch (key) {
    case Key::Home: r = 0; break;
    case Key::End: r = last; backwards = true; break;
    case Key::Up: backwards = true; if (r) --r; break;
    case Key::Down: if (!initial && r < last) ++r; break;
    case Key::Left: if (c) --c; break;
    case Key::Right: if (!initial && c + 1 < columns_.size()) ++c; break;
    case Key::PageUp:
        backwards = true;
        r = indexAt(y_, std::max(0.f, y_[r] - bodyHeight()));
        break;
    case Key::PageDown:
        r = std::min(last, indexAt(y_, y_[r] + bodyHeight()));
        break;
    default: return false;
    }
    while (r < rowCount() && !row(r).selectable)
        r = backwards ? r - 1 : r + 1;
    if (r < rowCount()) {
        reveal({r, c});
        selectCell(r, c, mods & ModShift);
    }
    return true;
}

bool DataGridView::onKey(const KeyEvent& e, Context& ctx)
{
    if (!e.pressed || !rowCount() || columns_.empty())
        return false;
    if ((e.mods & (ModCtrl | ModSuper)) && e.key == Key::C && hasSelection()) {
        ctx.copy(selectedText());
        return true;
    }
    const auto r = currentRow();
    if (r != none && e.key == Key::Return) {
        cellActivated.emit(r, currentCol());
        return true;
    }
    if (r != none && e.key == Key::Space && row(r).checkable) {
        toggleCheck(r);
        return true;
    }
    if (r != none && role == SemanticRole::Tree && currentCol() == 0 && group(row(r))
        && (e.key == Key::Left || e.key == Key::Right)) {
        const bool expand = e.key == Key::Right;
        if (row(r).expanded != expand) {
            setExpanded(r, expand);
            return true;
        }
    }
    ensureLayout(ctx);
    return navigate(e.key, e.mods);
}
