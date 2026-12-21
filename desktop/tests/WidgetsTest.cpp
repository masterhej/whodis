#include "Appearance.h"
#include "DataGridView.h"
#include "EmbeddedResources.h"
#include "TestSupport.h"
#include "WorkbenchControls.h"

#include <cmath>

#include <nuski/agent/agent_bridge.h>
#include <nuski/gfx/image.h>

using namespace nuski::ui;
using namespace nuski::window;

namespace {
using Grid = DataGridView;
using Row = Grid::Row;
using Cell = Grid::Cell;
using namespace std::chrono_literals;

bool isGlyph(const nuski::gfx::DrawPrim& prim)
{
    return prim.kind == static_cast<std::uint8_t>(nuski::gfx::PrimKind::GlyphMask);
}

const std::vector<Grid::ColumnConfig> columns{
    {"Name", 1, 140, 56, true}, {"Count", 1, 100, 56, true, true}
};

Row item(std::string name, int n)
{
    Cell count{std::to_string(n)};
    count.sortInt = n;
    return Row{{Cell{std::move(name)}, std::move(count)}};
}

struct Scene {
    nuski::HeadlessEventLoop loop;
    std::unique_ptr<WindowSession> session = WindowSession::createHeadless(loop);
    OverlayStack& root = session->root();
    UiContext& ctx = session->context();
    nuski::gfx::DrawList frame;

    void draw(float width = 480, float height = 240, float scale = 1)
    {
        frame.clear();
        ctx.RenderFrame(root, frame, width, height, scale);
    }

    void click(float x, float y, std::uint8_t mods = 0, MouseButton button = MouseButton::Left)
    {
        ctx.dispatch(root, PointerButtonEvent{x, y, button, true, mods});
        ctx.dispatch(root, PointerButtonEvent{x, y, button, false, mods});
    }

    bool key(Widget& widget, Key key, std::uint8_t mods = 0)
    {
        KeyEvent event;
        event.pressed = true;
        event.key = key;
        event.mods = mods;
        return widget.onKey(event, ctx);
    }
};
} // namespace

TEST_CASE("Grid divider drag is debounced and persisted by column count")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    grid.configurePersistence("grid", {1, 2});
    grid.setRows({item("Resizing", 1)});
    scene.draw(900);
    REQUIRE(grid.columns()[0].width == 300);
    int changes = 0;
    grid.keep(grid.columnWidthsChanged.connect([&] { ++changes; }));
    scene.ctx.dispatch(scene.root, PointerButtonEvent{300, 12, MouseButton::Left, true});
    scene.ctx.dispatch(scene.root, PointerMoveEvent{120, 12});
    grid.onPointer({120, 12, MouseButton::Right, false}, scene.ctx);
    CHECK(grid.rowHeight(0) == 0);
    scene.loop.advance(50ms);
    scene.ctx.dispatch(scene.root, PointerMoveEvent{20, 12});
    scene.ctx.dispatch(scene.root, PointerButtonEvent{20, 12, MouseButton::Left, false});
    CHECK(grid.rowHeight(0) == 0);
    scene.loop.advance(30ms);
    scene.loop.runOnce(0);
    CHECK(!SettingsStore().contains("grid/widths"));
    CHECK(changes == 2);
    CHECK(grid.columns()[0].width == 56);
    scene.loop.advance(50ms);
    scene.loop.runOnce(0);
    Grid restored(columns);
    restored.configurePersistence("grid", {1, 1});
    CHECK(restored.columns()[0].width == 56);
    CHECK(restored.columns()[1].width == 600);
    Grid other({{"Only"}});
    other.configurePersistence("grid", {1});
    CHECK(other.columns()[0].width == 720);
}

TEST_CASE("Destroying a detached grid flushes its last resize and cancels the timer")
{
    WhodisTest::TempSettingsGuard guard;
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    grid.configurePersistence("pending", {1, 1});
    scene.draw();
    const auto timers = scene.loop.activeTimerCount();
    grid.setColumnWidth(0, 93);
    CHECK(scene.loop.activeTimerCount() == timers + 1);
    scene.root.take(grid).reset();
    CHECK(scene.loop.activeTimerCount() == timers);
    Grid restored(columns);
    restored.configurePersistence("pending", {1, 1});
    CHECK(restored.columns()[0].width == 93);
}

TEST_CASE("Grid wraps text and invalidates row heights on resize")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    grid.setRows({item("short", 1), item("These words wrap over multiple lines in a narrow cell", 2)});
    scene.draw();
    CHECK(grid.rowHeight(0) >= 24);
    CHECK(grid.rowHeight(1) > grid.rowHeight(0));
    grid.setColumnWidth(0, 480);
    scene.draw(640);
    CHECK(grid.rowHeight(1) == grid.rowHeight(0));
}

TEST_CASE("HiDPI grid preserves logical row height and keeps both lines inside the cell")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(std::vector<Grid::ColumnConfig>{{"", 1, 140}});
    grid.setRows({Row{{Cell{"M\r\nM"}}}});
    scene.draw();
    const float height = grid.rowHeight(0);
    constexpr float scale = 2;
    scene.draw(480, 240, scale);
    CHECK(std::abs(grid.rowHeight(0) - height) <= 2);
    const float top = (grid.bounds.y + Grid::headerHeight) * scale;
    const float bottom = top + grid.rowHeight(0) * scale;
    int glyphs = 0;
    for (const auto& prim : scene.frame.prims()) {
        if (!isGlyph(prim))
            continue;
        CHECK(prim.x0 >= grid.bounds.x * scale);
        CHECK(prim.x1 <= (grid.bounds.x + grid.columns()[0].width) * scale);
        CHECK(prim.y0 >= top);
        CHECK(prim.y1 <= bottom);
        CHECK((prim.y0 + prim.y1 < top + bottom) == (glyphs == 0));
        ++glyphs;
    }
    CHECK(glyphs == 2);
}

TEST_CASE("Tree chevrons, keyboard expansion and checkbox use visible row indices")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    auto parent = item("Parent", 1);
    parent.isGroup = true;
    parent.children = {item("Child", 2)};
    parent.children.front().checkable = true;
    grid.setTreeRows({parent, item("Last", 3)});
    scene.draw();
    CHECK(grid.role == SemanticRole::Tree);
    REQUIRE(grid.rowCount() == 3);
    CHECK(grid.row(1).depth == 1);
    CHECK(scene.key(grid, Key::Right));
    CHECK(grid.currentRow() == 0);
    scene.click(22, 48);
    CHECK(grid.rowCount() == 2);
    grid.selectCell(0, 0);
    CHECK(scene.key(grid, Key::Right));
    REQUIRE(grid.rowCount() == 3);
    scene.draw();
    std::size_t toggled = Grid::none;
    grid.keep(grid.checkToggled.connect([&](std::size_t r, bool checked) {
        if (checked)
            toggled = r;
    }));
    scene.click(38, 48 + grid.rowHeight(0));
    CHECK(toggled == 1);
    CHECK(grid.row(1).checked);
    CHECK(scene.key(grid, Key::Left));
    CHECK(grid.rowCount() == 2);
}

TEST_CASE("Grid paints malformed bytes and CRLF without changing the copied cell")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    const std::string raw = "\x80\x80\x80\x80\r\nZ";
    grid.setRows({item("first", 1), item(raw, 2)});
    scene.draw();
    CHECK(grid.rowHeight(1) > grid.rowHeight(0));
    CHECK(scene.key(grid, Key::End));
    CHECK(scene.key(grid, Key::Down));
    CHECK(grid.selectedText() == raw);
    scene.draw(480, 240, 2);
    CHECK(grid.selectedText() == raw);
}

TEST_CASE("Grid comparison highlights keep glyphs readable on light and dark surfaces")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(std::vector<Grid::ColumnConfig>{{"", 1, 140}});
    const nuski::Color highlight{235, 166, 30, 85};
    grid.setRows({Row{{Cell{"M", {}, highlight}}}});
    for (bool dark : {false, true}) {
        auto& theme = scene.ctx.theme;
        theme = Appearance::toThemeTokens(Appearance::themedPalette(Appearance::defaultLightPalette(), dark));
        scene.draw();
        const auto prims = scene.frame.prims();
        CHECK(std::ranges::any_of(prims, [&](const auto& prim) {
            return prim.fill_rgba == UiContext::rgba(highlight).premultiply().pack();
        }));
        const auto glyph = std::find_if(prims.begin(), prims.end(), isGlyph);
        REQUIRE(glyph != prims.end());
        REQUIRE(glyph->fill_rgba == theme.text.rgba8());
        const auto background = nuski::blend(highlight, theme.surface);
        CHECK(background != theme.surface);
        CHECK(Appearance::contrastRatio(theme.text, background) >= Appearance::MinimumTextContrast);
    }
}

TEST_CASE("Grid styling, tooltip, activation and nonselectable rows survive replacing data")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    scene.draw();
    auto styled = item("A", 1);
    const nuski::Color color{21, 52, 83, 255};
    styled.cells[0].background = color;
    styled.cells[0].bold = true;
    styled.cells[0].tooltip = "Details";
    auto disabled = item("B", 2);
    disabled.selectable = false;
    grid.setRows({styled, disabled});
    grid.onMove({20, 44}, scene.ctx);
    CHECK(grid.tooltip == "Details");
    Grid::Position activated{Grid::none, Grid::none};
    grid.keep(grid.cellActivated.connect([&](auto r, auto c) { activated = {r, c}; }));
    grid.onPointer({20, 44, MouseButton::Left, true, 0, 2}, scene.ctx);
    CHECK(activated == Grid::Position(0, 0));
    grid.clearSelection();
    scene.draw();
    bool background = false;
    int boldGlyphs = 0;
    for (const auto& prim : scene.frame.prims()) {
        background |= prim.fill_rgba == color.rgba8();
        if (isGlyph(prim) && prim.x0 < 140 && prim.y0 >= Grid::headerHeight
            && prim.y0 < Grid::headerHeight + grid.rowHeight(0))
            ++boldGlyphs;
    }
    CHECK(background);
    CHECK(boldGlyphs == 2);
    scene.click(20, 44 + grid.rowHeight(0));
    CHECK(!grid.hasSelection());
    grid.onPointer({20, 44 + grid.rowHeight(0), MouseButton::Left, true, 0, 2}, scene.ctx);
    CHECK(activated == Grid::Position(0, 0));
    CHECK(!grid.hasSelection());
    grid.selectRow(1);
    CHECK(!grid.hasSelection());
}

TEST_CASE("Scrolled grid headers clip to each column and leave both gutters out of hit tests")
{
    Scene scene;
    auto& panel = scene.root.emplace<FlexBox>(Direction::Column, 0, 12);
    auto& grid = panel.emplace<Grid>(columns);
    grid.flexGrow = 1;
    auto row = item("Data", 1);
    row.cells[0].tooltip = row.cells[1].tooltip = "Cell";
    grid.setRows(std::vector<Row>(20, row));
    scene.draw(204, 150);
    REQUIRE(grid.maximum() > 0);
    REQUIRE(grid.scrollToX(16));
    scene.draw(204, 150);
    REQUIRE(grid.offsetX() > 0);
    const float divider = grid.bounds.x + grid.columns()[0].width - grid.offsetX();
    const float bottom = grid.bounds.y + Grid::headerHeight;
    bool first = false, second = false;
    for (const auto& prim : scene.frame.prims()) {
        if (!isGlyph(prim) || prim.y0 >= bottom)
            continue;
        REQUIRE(prim.clip_id != 0);
        const auto clip = scene.frame.clipBounds(prim.clip_id);
        CHECK(clip.x >= grid.bounds.x);
        CHECK(clip.right() <= grid.bounds.right() - 10);
        CHECK(clip.bottom() <= bottom);
        first |= clip.right() == divider;
        second |= clip.x == divider;
    }
    CHECK(first && second);
    grid.onMove({grid.bounds.right() - 2, bottom + 10}, scene.ctx);
    CHECK(grid.tooltip.empty());
    grid.onMove({divider, grid.bounds.bottom() - 2}, scene.ctx);
    CHECK(grid.tooltip.empty());
    grid.onMove({grid.bounds.x - 1, bottom + 10}, scene.ctx);
    CHECK(grid.tooltip.empty());
}

TEST_CASE("Extended selection copies rectangular and disjoint cells in row order")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    grid.setRows({item("a\tb\rc\nd", 10), item("second", 2)});
    scene.draw();
    const float second = 46 + grid.rowHeight(0);
    scene.click(40, 46);
    CHECK(grid.selectedText() == "a\tb\rc\nd");
    scene.click(170, second, ModCtrl);
    CHECK(grid.selectedText() == "a b c d\n2");
    scene.click(40, 46, ModShift);
    REQUIRE(grid.selectedCells().size() == 4);
    CHECK(grid.selectedText() == "a b c d\t10\nsecond\t2");
    bool requested = false;
    grid.keep(grid.contextMenuRequested.connect([&](auto r, auto c, float x, float y) {
        requested = r == 1 && c == 0 && x == 40 && y == second;
    }));
    scene.click(40, second, 0, MouseButton::Right);
    CHECK(requested);
    CHECK(grid.selectedCells().size() == 4);
    CHECK(scene.key(grid, Key::C, ModCtrl));
    CHECK(scene.ctx.paste() == grid.selectedText());
    grid.setSelectionMode(Grid::SelectionMode::RowsSingle);
    CHECK(!grid.hasSelection());
    grid.selectRow(1);
    CHECK(grid.selectedText() == "second\t2");
    CHECK(scene.key(grid, Key::Up));
    CHECK(grid.currentRow() == 0);
    CHECK(grid.selectedCells().size() == 2);
}

TEST_CASE("Local sorting handles case and numeric metadata, external sorting only signals")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    grid.setRows({item("Zulu", 2), item("alpha", 10)});
    scene.draw();
    scene.click(40, 10);
    CHECK(grid.row(0).cells[0].text == "alpha");
    grid.sortByColumn(1, SortOrder::Ascending);
    CHECK(grid.row(0).cells[0].text == "Zulu");
    grid.setExternalSort(true);
    bool requested = false;
    grid.keep(grid.sortChanged.connect([&](auto col, auto order) {
        requested = col == 1 && order == SortOrder::Descending;
    }));
    scene.click(160, 10);
    CHECK(requested);
    CHECK(grid.row(0).cells[0].text == "Zulu");
}

TEST_CASE("A thousand streaming rows paint only the visible range")
{
    Scene scene;
    auto& grid = scene.root.emplace<Grid>(columns);
    for (int i = 0; i < 1000; ++i)
        grid.appendRow(item("Record", i));
    scene.draw(180);
    CHECK(grid.maximumX() > 0);
    CHECK(grid.maximum() > 20000);
    CHECK(grid.visibleRowRange().second < 12);
    REQUIRE(scene.key(grid, Key::End));
    CHECK(grid.currentRow() == 999);
    CHECK(grid.visibleRowRange().second == 1000);
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 30; ++i) {
        grid.scrollTo(i * 500);
        scene.draw(180);
        CHECK(scene.frame.prims().size() < 500);
    }
    CHECK(std::chrono::steady_clock::now() - start < 2s);
    CHECK(scene.key(grid, Key::Home));
    CHECK(grid.offset() == 0);
    CHECK(scene.key(grid, Key::Right));
    CHECK(grid.offsetX() > 0);
    const auto thumb = grid.handle();
    const float x = thumb.x + thumb.width / 2, y = thumb.y + thumb.height / 2;
    scene.ctx.dispatch(scene.root, PointerButtonEvent{x, y, MouseButton::Left, true});
    scene.ctx.dispatch(scene.root, PointerMoveEvent{x, y + 60});
    scene.ctx.dispatch(scene.root, PointerButtonEvent{x, y + 60, MouseButton::Left, false});
    CHECK(grid.offset() > 0);
}

TEST_CASE("Dynamic and editable combo boxes update choices")
{
    DynamicComboBox combo;
    combo.setOptions({"One", "Two"}, {"a", "b"}, 1);
    CHECK(combo.currentData() == "b");
    CHECK(combo.currentText() == "Two");
    CHECK(combo.selectByData("a"));
    CHECK(!combo.selectByData("missing"));
    CHECK(combo.selectByData("b"));
    combo.clear();
    CHECK(combo.count() == 0);
    CHECK(combo.currentIndex() == 0);
    CHECK(combo.currentText().empty());
    CHECK(combo.currentData().empty());
    combo.setOptions({"Next"}, {"new"});
    CHECK(combo.currentIndex() == 0);
    CHECK(combo.currentText() == "Next");
    CHECK(combo.currentData() == "new");

    Scene scene;
    auto& panel = scene.root.emplace<FlexBox>(Direction::Column);
    auto& editable = panel.emplace<EditableComboBox>();
    std::string changed;
    editable.keep(editable.changed.connect([&](std::string text) { changed = std::move(text); }));
    editable.setOptions({"Default", "Alternate"});
    editable.lineEdit().setText("Custom");
    CHECK(editable.text() == "Custom");
    scene.draw();
    editable.open();
    scene.draw();
    auto* menu = dynamic_cast<PopupMenu*>(scene.root.top());
    REQUIRE(menu);
    menu->highlight(1);
    CHECK(scene.key(*menu, Key::Return));
    CHECK(editable.text() == "Alternate");
    CHECK(changed == "Alternate");
}

TEST_CASE("Tabs added after drawing are immediately clickable and update overflow")
{
    Scene scene;
    auto& tabs = scene.root.emplace<ClosableTabBar>();
    tabs.addTab("A");
    scene.draw(180, 36);
    std::size_t closed = Grid::none;
    tabs.keep(tabs.closeRequested.connect([&](auto i) { closed = i; }));
    tabs.addTab("B");
    CHECK(!tabs.overflow());
    scene.click(132, 18);
    CHECK(closed == 1);
    tabs.addTab("C");
    CHECK(tabs.overflow());
}

TEST_CASE("Closable tabs navigate, rename, scroll and close")
{
    Scene scene;
    auto& tabs = scene.root.emplace<ClosableTabBar>();
    tabs.addTab("Pinned", "Fixed", false);
    tabs.addTab("Second");
    tabs.addTab("Third");
    tabs.setTabTitle(1, "Renamed");
    tabs.setTabTooltip(1, "New tip");
    scene.draw(180, 36);
    CHECK(tabs.overflow());
    scene.click(168, 16);
    scene.click(14, 16);
    CHECK(tabs.currentIndex() != 0);
    tabs.select(1);
    CHECK(tabs.value == "Renamed");
    std::size_t close = Grid::none;
    tabs.keep(tabs.closeRequested.connect([&](auto index) { close = index; }));
    CHECK(scene.key(tabs, Key::Home));
    CHECK(scene.key(tabs, Key::Delete));
    CHECK(close == Grid::none);
    CHECK(scene.key(tabs, Key::Right));
    CHECK(scene.key(tabs, Key::Delete));
    CHECK(close == 1);
    tabs.removeTab(close);
    CHECK(tabs.tabCount() == 2);
    CHECK(tabs.value == "Third");
    scene.draw(480, 36);
    CHECK(!tabs.overflow());
}

TEST_CASE("Wrapped text supports mouse and grapheme selection, scrolling and copy")
{
    Scene scene;
    auto& view = scene.root.emplace<WrappedTextView>("écho line one\nsecond line\nthird line\nlast line");
    scene.draw(100, 50);
    CHECK(view.maximum() > 0);
    CHECK(view.maximumX() == 0);
    CHECK(scene.key(view, Key::Right, ModShift));
    CHECK(view.selectedText() == "é");
    CHECK(scene.key(view, Key::A, ModCtrl));
    CHECK(view.selectedText() == view.text());
    CHECK(scene.key(view, Key::C, ModCtrl));
    CHECK(scene.ctx.paste() == view.text());
    view.clearSelection();
    CHECK(!view.hasSelection());
    scene.ctx.dispatch(scene.root, PointerButtonEvent{6, 12, MouseButton::Left, true});
    scene.ctx.dispatch(scene.root, PointerMoveEvent{44, 12});
    scene.ctx.dispatch(scene.root, PointerButtonEvent{44, 12, MouseButton::Left, false});
    CHECK(view.hasSelection());
    CHECK(view.onScroll(ScrollEvent{30, 20, 0, 30}, scene.ctx));
    CHECK(view.offset() > 0);
    view.setText("New");
    CHECK(!view.hasSelection());
    CHECK(view.offset() == 0);
}

TEST_CASE("Monospace wrapped text uses the configured face for layout, painting and selection")
{
    Scene scene;
    auto& view = scene.root.emplace<WrappedTextView>(std::string(32, 'i'));
    const auto face = scene.ctx.monospaceFont().value_or(scene.ctx.font());
    constexpr float width = 100, height = 240, padding = 6;
    scene.draw(width, height);
    view.monospace = true;
    scene.ctx.setMonospaceFont(face);
    const auto size = view.measure(width, height);
    CHECK(size.width > 0 && size.height > 0);
    scene.draw(width, height);
    const auto layout = scene.ctx.wrapText(view.text(), 14, width - 2 * padding, true);
    REQUIRE(layout.lines.size() > 1);
    const auto prims = scene.frame.prims();
    const auto glyph = std::find_if(prims.begin(), prims.end(), isGlyph);
    REQUIRE(glyph != prims.end());
    CHECK(glyph->x1 - glyph->x0 == face.rasterize(face.glyphId(U'i'), 14).width);

    const auto& second = layout.lines[1];
    const float x = padding + second.run.caretX26_6(1) / 64.f;
    const float y = padding + 1.5f * static_cast<float>(layout.lineHeight);
    scene.click(x, y);
    CHECK(view.semanticTextInfo()->caretByte == second.beginByte + 1);
    scene.click(padding, padding + 1, ModShift);
    CHECK(view.selectedText() == view.text().substr(0, second.beginByte + 1));
    scene.draw(width, height);
    CHECK(std::ranges::any_of(scene.frame.prims(), [&](const auto& prim) {
        return isGlyph(prim) && prim.fill_rgba == scene.ctx.theme.onSelection.rgba8();
    }));
}

TEST_CASE("Wrapped text keeps caret and selection on original CRLF and malformed byte offsets")
{
    Scene scene;
    const std::string first = "\x80\x80\x80\x80";
    const std::string raw = first + "\r\nZ";
    auto& view = scene.root.emplace<WrappedTextView>(raw);
    scene.draw(160, 34);
    REQUIRE(view.maximum() > 0);
    CHECK(scene.key(view, Key::End, ModShift));
    CHECK(view.selectedText() == first);
    CHECK(scene.key(view, Key::Down, ModShift));
    CHECK(scene.key(view, Key::End, ModShift));
    CHECK(view.selectedText() == raw);
    CHECK(view.semanticTextInfo()->caretByte == raw.size());
    scene.draw(160, 34);
    for (const auto& prim : scene.frame.prims()) {
        if (isGlyph(prim)) {
            REQUIRE(prim.clip_id != 0);
            CHECK(scene.frame.clipBounds(prim.clip_id).right() <= view.bounds.right() - 10);
        }
    }
    CHECK(scene.key(view, Key::Home, ModShift));
    CHECK(view.selectedText() == first + "\r\n");
    CHECK(scene.key(view, Key::End));
    CHECK(scene.key(view, Key::Left, ModShift));
    CHECK(view.selectedText() == "Z");
}

TEST_CASE("Wrapped text handles keys and clicks immediately after replacing the text")
{
    Scene scene;
    auto& view = scene.root.emplace<WrappedTextView>("Old");
    scene.draw();
    view.setText("New text\r\nNext");
    REQUIRE(scene.key(view, Key::End, ModShift));
    CHECK(view.selectedText() == "New text");
    view.setText("Replacement");
    scene.click(160, 12, ModShift);
    CHECK(view.selectedText() == "Replacement");
}

TEST_CASE("HiDPI wrapped text uses the same run for selection, glyphs and hit testing")
{
    Scene scene;
    const std::string line = "MMMM\x80\tMMMM";
    const std::string raw = line + "\r\n" + line;
    auto& view = scene.root.emplace<WrappedTextView>(raw);
    constexpr float scale = 2;
    scene.draw(160, 100, scale);
    CHECK(scene.key(view, Key::End, ModShift));
    REQUIRE(view.selectedText() == line);
    CHECK(scene.key(view, Key::Down, ModShift));
    CHECK(view.selectedText() == raw);
    CHECK(scene.key(view, Key::Up, ModShift));
    CHECK(view.selectedText() == line);
    CHECK(scene.key(view, Key::Down));
    CHECK(scene.key(view, Key::Left, ModShift));
    REQUIRE(view.selectedText() == "M");
    scene.draw(160, 100, scale);

    const auto prims = scene.frame.prims();
    auto mark = std::find_if(prims.begin(), prims.end(), [&](const auto& prim) {
        return prim.kind == static_cast<std::uint8_t>(nuski::gfx::PrimKind::RoundedRect)
            && prim.fill_rgba == scene.ctx.theme.selection.rgba8();
    });
    REQUIRE(mark != prims.end());
    const auto run = nuski::gfx::TextLayout::shape(line, scene.ctx.glyphs.fonts, 14, scale);
    const float left = (view.bounds.x + 6) * scale;
    CHECK(std::abs(mark->x0 - left - run.caretX26_6(line.size() - 1) / 64.) <= 1);
    CHECK(std::abs(mark->x1 - left - run.width()) <= 1);
    bool normal = false, selected = false;
    for (const auto& prim : prims) {
        if (!isGlyph(prim))
            continue;
        const float x = (prim.x0 + prim.x1) / 2, y = (prim.y0 + prim.y1) / 2;
        if (x >= mark->x0 && x < mark->x1 && y >= mark->y0 && y < mark->y1) {
            normal |= prim.fill_rgba == scene.ctx.theme.text.rgba8();
            selected |= prim.fill_rgba == scene.ctx.theme.onSelection.rgba8();
        }
    }
    CHECK(normal && selected);
    scene.click((mark->x0 + 1) / scale, (mark->y0 + mark->y1) / (2 * scale));
    CHECK(view.semanticTextInfo()->caretByte == raw.size() - 1);
    CHECK(scene.key(view, Key::End, ModShift));
    CHECK(view.selectedText() == "M");
}

TEST_CASE("Headless session starts with the embedded icon and optional system monospace face")
{
    const auto icon = nuski::gfx::decodePng(WhodisResources::appIconPng());
    REQUIRE(icon);
    CHECK(icon->width == 512 && icon->height == 512);
    Scene scene;
    const auto mono = scene.ctx.monospaceFont();
    if (mono) {
        CHECK(!mono->names().italic);
        CHECK(mono->glyphMetrics(mono->glyphId(U'i')).advance
              == mono->glyphMetrics(mono->glyphId(U'W')).advance);
    } else {
        CHECK(&scene.ctx.fontCollection(true) == &scene.ctx.fontCollection(false));
    }
    scene.root.emplace<WrappedTextView>("Whodis").monospace = true;
    CHECK(scene.session->renderFrame());
}

TEST_CASE("Headless session skips minimized zero-size frames and renders on restore")
{
    Scene scene;
    auto& window = scene.session->window();
    REQUIRE(scene.session->renderFrame());
    window.injectPlatformEvent(WindowStateEvent{true});
    window.injectEvent(ResizeEvent{});
    scene.loop.run();
    CHECK(!scene.session->renderFrame());
    window.injectEvent(ResizeEvent{320, 240, 640, 480, 2});
    window.injectPlatformEvent(WindowStateEvent{false});
    scene.loop.run();
    CHECK(scene.session->renderFrame());
}

TEST_CASE("Headless session presents, follows theme changes and defers close")
{
    Scene scene;
    scene.root.emplace<WrappedTextView>("Headless");
    REQUIRE(scene.session->renderFrame());
    const auto light = scene.ctx.theme.window;
    scene.session->window().injectPlatformEvent(ThemeChangedEvent{true, {}});
    scene.session->requestFrame();
    scene.session->requestFrame();
    scene.loop.runOnce(0);
    CHECK(light != scene.ctx.theme.window);
    bool closed = false;
    scene.session->onClose = [&] { closed = true; };
    scene.session->window().injectEvent(CloseEvent{});
    scene.loop.run();
    CHECK(closed);
}

TEST_CASE("Populated workbench passes AgentBridge passive audit")
{
    Scene scene;
    auto& panel = scene.root.emplace<FlexBox>(Direction::Column, 8, 12);
    auto& tabs = panel.emplace<ClosableTabBar>();
    tabs.semanticId = "tabs";
    tabs.addTab("Results");
    tabs.addTab("Details");
    auto& grid = panel.emplace<Grid>(columns);
    grid.semanticId = "records";
    grid.setRows({item("First", 1), item("Second", 2)});
    grid.flexGrow = 1;
    auto& details = panel.emplace<WrappedTextView>("Select a record to inspect its details.");
    details.semanticId = "details";
    nuski::agent::AgentBridge bridge(scene.root, scene.ctx, 800, 600);
    REQUIRE(bridge.settle());
    REQUIRE(bridge.hasCoherentPixels());
    const auto report = bridge.auditPassive();
    for (const auto& violation : report.violations)
        std::cerr << violation.semanticId << " " << violation.audit << " " << violation.message << '\n';
    CHECK(!report.incomplete);
    CHECK(report.passed);
    CHECK(report.violations.empty());
}

WHODIS_TEST_MAIN()
