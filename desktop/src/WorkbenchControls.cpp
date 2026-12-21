#include "WorkbenchControls.h"
#include "Appearance.h"
#include "EmbeddedResources.h"

#include <algorithm>
#include <cmath>
#include <stdexcept>

#include <nuski/gfx/image.h>
#include <nuski/gpu/gpu_presenter.h>
#include <nuski/ui/icons.h>

using namespace nuski::ui;
using namespace nuski::window;

DynamicComboBox::DynamicComboBox() : ComboBox({})
{
    accessibleName = "Options";
}

void DynamicComboBox::setOptions(std::vector<std::string> labels, std::vector<std::string> data,
                                 std::size_t selected)
{
    // SegmentedControl only accepts indices into the current option list.
    if (labels.empty() && currentIndex() != 0)
        select(0);
    options_ = std::move(labels);
    data_ = std::move(data);
    data_.resize(std::min(count(), data_.size()));
    while (data_.size() < count())
        data_.push_back(options_[data_.size()]);
    if (count())
        select(std::min(selected, count() - 1));
    value = currentText();
}

std::string DynamicComboBox::currentText() const
{
    return currentIndex() < count() ? options_[currentIndex()] : std::string{};
}

std::string DynamicComboBox::currentData() const
{
    return currentIndex() < count() ? data_[currentIndex()] : std::string{};
}

bool DynamicComboBox::selectByData(std::string_view data)
{
    auto found = std::find(data_.begin(), data_.end(), data);
    if (found == data_.end())
        return false;
    select(found - data_.begin());
    return true;
}

void DynamicComboBox::clear()
{
    setOptions({});
}

EditableComboBox::EditableComboBox()
    : FlexBox(Direction::Row, 2)
    , edit_(emplace<LineEdit>())
    , enterPressed(edit_.enterPressed)
    , changed(edit_.changed)
{
    edit_.accessibleName = "Custom value";
    edit_.flexGrow = 1;
    auto& button = emplace<ToolButton>("", "Choose preset");
    button.variant = ButtonVariant::Tonal;
    button.setMaskProvider("combo/chevronDown", [](unsigned px) {
        return nuski::ui::icons::render(nuski::ui::icons::chevronDown, px);
    });
    button.preferred = {32, 32};
    button.flexShrink = 0;
    keep(button.clicked.connect([weak = nuski::WeakRef(*this)] {
        weak.invoke(&EditableComboBox::open);
    }));
}

void EditableComboBox::open()
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx || options_.empty())
        return;
    auto menu = std::make_unique<PopupMenu>();
    menu->minimumWidth = bounds.width;
    for (const auto& option : options_)
        menu->addItem(option, option, true, option == text());
    menu->keep(menu->triggered.connect([weak = nuski::WeakRef(*this)](std::string choice) {
        weak.invoke([&](EditableComboBox& combo) { combo.setText(std::move(choice)); });
    }));
    stack->push(std::move(menu), *ctx, bounds);
}

namespace {
constexpr float buttonWidth = 28;
constexpr float padding = 6;
constexpr float textSize = 14;

bool hasMissingGlyphs(std::string_view text, const nuski::gfx::FontCollection& fonts)
{
    for (std::size_t pos = 0; pos < text.size();) {
        const auto scalar = nuski::gfx::decodeUtf8(text, pos);
        if (scalar.codepoint > 127 && !fonts.hasGlyph(scalar.codepoint))
            return true;
        pos = scalar.next_byte;
    }
    return false;
}
} // namespace

ClosableTabBar::ClosableTabBar() : Widget(SemanticRole::TabList, "Tabs")
{
    states.focusable = true;
    flexShrink = 0;
}

std::size_t ClosableTabBar::addTab(std::string title, std::string tip, bool closable)
{
    const auto i = tabCount();
    tabs_.push_back({std::move(title), std::move(tip), closable});
    if (!i)
        select(i);
    else
        layoutTabs();
    return i;
}

void ClosableTabBar::removeTab(std::size_t i)
{
    if (i >= tabCount())
        return;
    tabs_.erase(tabs_.begin() + i);
    const auto old = current_;
    if (tabs_.empty())
        current_ = std::string::npos;
    else if (i < current_ || current_ == tabCount())
        --current_;
    value = tabs_.empty() ? "" : tabs_[current_].title;
    layoutTabs();
    reveal();
    if (old != current_ || old == i)
        changed.emit(current_);
}

void ClosableTabBar::setTabTitle(std::size_t i, std::string title)
{
    if (i < tabCount()) {
        tabs_[i].title = std::move(title);
        if (i == current_)
            value = tabs_[i].title;
        layoutTabs();
    }
}

void ClosableTabBar::setTabTooltip(std::size_t i, std::string tip)
{
    if (i < tabCount())
        tabs_[i].tooltip = std::move(tip);
}

void ClosableTabBar::select(std::size_t i)
{
    if (i >= tabCount())
        return;
    const bool different = current_ != i;
    current_ = i;
    value = tabs_[i].title;
    layoutTabs();
    reveal();
    if (different)
        changed.emit(i);
}

SizeF ClosableTabBar::measure(float, float)
{
    return sized({320, 36});
}

float ClosableTabBar::available() const
{
    return std::max(0.f, bounds.width - (overflow() ? 2 * buttonWidth : 0));
}

void ClosableTabBar::layoutTabs()
{
    total_ = 0;
    for (auto& tab : tabs_) {
        tab.start = total_;
        const float extra = tab.closable ? buttonWidth : 0;
        tab.width = std::clamp(textWidth(tab.title) + 20 + extra, 72.f, 240.f);
        total_ += tab.width;
    }
    scroll_ = std::clamp(scroll_, 0.f, std::max(0.f, total_ - available()));
}

void ClosableTabBar::reveal()
{
    if (current_ >= tabCount() || !overflow())
        return;
    const auto& tab = tabs_[current_];
    scroll_ = std::clamp(scroll_, std::max(0.f, tab.start + tab.width - available()),
                         std::max(tab.start, tab.start + tab.width - available()));
}

void ClosableTabBar::arrange(RectF box)
{
    const float oldWidth = bounds.width;
    setBounds(box);
    layoutTabs();
    if (box.width != oldWidth)
        reveal();
}

void ClosableTabBar::paint(Painter& p, UiContext& ctx)
{
    ctx.fill(p, bounds, ctx.theme.surfaceRaised);
    p.pushClip(ctx.physical({bounds.x, bounds.y, available(), bounds.height}));
    for (std::size_t i = 0; i < tabCount(); ++i) {
        const auto& tab = tabs_[i];
        RectF box{bounds.x + tab.start - scroll_, bounds.y, tab.width, bounds.height};
        if (box.right() <= bounds.x || box.x >= bounds.x + available())
            continue;
        if (i == current_) {
            ctx.fill(p, box, ctx.theme.surface);
            ctx.fill(p, {box.x, box.bottom() - 3, box.width, 3}, ctx.theme.accent);
        }
        if (tab.closable) {
            RectF close{box.right() - buttonWidth, box.y, buttonWidth, box.height};
            ctx.text(p, close, "×", ctx.theme.text, 16, true);
            box.width -= buttonWidth;
        }
        ctx.text(p, inset(box, 8, 0), tab.title, ctx.theme.text, 14, true);
    }
    p.popClip();
    if (overflow()) {
        p.pushClip(ctx.physical(bounds));
        RectF button{bounds.x + available(), bounds.y, buttonWidth, bounds.height};
        ctx.text(p, button, "‹", ctx.theme.text, 18, true);
        button.x += buttonWidth;
        ctx.text(p, button, "›", ctx.theme.text, 18, true);
        p.popClip();
    }
}

std::size_t ClosableTabBar::tabAt(float x) const
{
    if (x < bounds.x || x >= bounds.x + available())
        return tabCount();
    const float local = x - bounds.x + scroll_;
    auto it = std::find_if(tabs_.begin(), tabs_.end(), [local](const Tab& tab) {
        return local < tab.start + tab.width;
    });
    return it - tabs_.begin();
}

bool ClosableTabBar::onMove(const PointerMoveEvent& e, UiContext&)
{
    const auto i = tabAt(e.x);
    tooltip = i < tabCount() ? tabs_[i].tooltip : "";
    return false;
}

bool ClosableTabBar::onPointer(const PointerButtonEvent& e, UiContext&)
{
    if (!e.pressed || e.button != MouseButton::Left)
        return false;
    if (overflow() && e.x >= bounds.x + available()) {
        const float step = std::max(48.f, available() / 2);
        const float delta = e.x < bounds.right() - buttonWidth ? -step : step;
        scroll_ = std::clamp(scroll_ + delta, 0.f, total_ - available());
        return true;
    }
    const auto i = tabAt(e.x);
    if (i == tabCount())
        return false;
    const auto& tab = tabs_[i];
    if (tab.closable && e.x - bounds.x + scroll_ >= tab.start + tab.width - buttonWidth)
        closeRequested.emit(i);
    else
        select(i);
    return true;
}

bool ClosableTabBar::onKey(const KeyEvent& e, UiContext&)
{
    if (!e.pressed || tabs_.empty())
        return false;
    switch (e.key) {
    case Key::Left: select(current_ ? current_ - 1 : tabCount() - 1); break;
    case Key::Right: select((current_ + 1) % tabCount()); break;
    case Key::Home: select(0); break;
    case Key::End: select(tabCount() - 1); break;
    case Key::Delete:
        if (tabs_[current_].closable)
            closeRequested.emit(current_);
        break;
    default: return false;
    }
    return true;
}

WrappedTextView::WrappedTextView(std::string text)
{
    role = SemanticRole::TextArea;
    states.focusable = true;
    accessibleName = "Text";
    horizontalPolicy = ScrollPolicy::Never;
    value = std::move(text);
}

void WrappedTextView::setText(std::string text)
{
    if (value == text)
        return;
    value = std::move(text);
    layout_ = {};
    wrapWidth_ = -1;
    scrollTo(0);
    selecting_ = false;
    select(0, 0);
}

std::optional<A11yTextInfo> WrappedTextView::semanticTextInfo() const
{
    return A11yTextInfo{caret_, anchor_, value.size(), false, true, true};
}

void WrappedTextView::select(std::size_t anchor, std::size_t caret)
{
    anchor = std::min(anchor, value.size());
    caret = std::min(caret, value.size());
    if (anchor == anchor_ && caret == caret_)
        return;
    const bool wasSelected = hasSelection();
    anchor_ = anchor;
    caret_ = caret;
    if (wasSelected || hasSelection())
        selectionChanged.emit();
}

void WrappedTextView::clearSelection()
{
    select(caret_, caret_);
}

std::string WrappedTextView::selectedText() const
{
    const auto [start, end] = std::minmax(anchor_, caret_);
    return value.substr(start, end - start);
}

SizeF WrappedTextView::measure(float, float)
{
    return sized({320, 160});
}

void WrappedTextView::wrap(UiContext& ctx, float width)
{
    width = std::max(1.f, width - padding * 2);
    const auto& fonts = ctx.fontCollection(monospace);
    if (width == wrapWidth_ && scale_ == ctx.scale && fontRevision_ == fonts.revision())
        return;
    // wrapText may replace missing punctuation with ASCII, shifting selection byte offsets.
    if (hasMissingGlyphs(value, fonts))
        layout_ = nuski::gfx::TextLayout::wrap(value, fonts, textSize,
                                              static_cast<double>(width) * ctx.scale, ctx.scale);
    else
        layout_ = ctx.wrapText(value, textSize, width, monospace);
    wrapWidth_ = width;
    scale_ = ctx.scale;
    fontRevision_ = fonts.revision();
}

float WrappedTextView::contentHeight(float width, float)
{
    if (auto* ctx = contextPtr())
        wrap(*ctx, width);
    return static_cast<float>(layout_.height / scale_) + padding * 2;
}

RectF WrappedTextView::contentRect() const
{
    RectF content = bounds;
    if (maximum() > 0)
        content.width = std::max(0.f, content.width - gutter);
    return content;
}

void WrappedTextView::ensureWrapped(UiContext& ctx)
{
    // Text or font changes can precede the frame that updates the scrollbar.
    if (contextPtr() == &ctx && (wrapWidth_ < 0 || fontRevision_ != ctx.fontCollection(monospace).revision()))
        ScrollArea::arrange(bounds);
    wrap(ctx, contentRect().width);
}

void WrappedTextView::paint(Painter& p, UiContext& ctx)
{
    ctx.fill(p, bounds, ctx.theme.surface);
    const auto content = contentRect();
    wrap(ctx, content.width);
    const float h = lineHeight();
    if (h <= 0)
        return;
    const auto first = static_cast<std::size_t>(std::max(0.f, offset() - padding) / h);
    float top = bounds.y + padding + first * h - offset();
    p.pushClip(ctx.physical(content));
    for (auto i = first; i < layout_.lines.size() && top < bounds.bottom(); ++i, top += h)
        paintLine(p, ctx, i, top);
    p.popClip();
}

void WrappedTextView::paintLine(Painter& p, UiContext& ctx, std::size_t i, float top)
{
    const auto& line = layout_.lines[i];
    const auto [start, end] = std::minmax(anchor_, caret_);
    const float h = lineHeight();
    const float left = bounds.x + padding;
    const float baseline = top * ctx.scale + static_cast<float>(line.ascent);
    auto draw = [&](nuski::Color color) {
        ctx.glyphs.draw(p, line.run, left * ctx.scale, baseline, textSize * ctx.scale, color, monospace);
    };
    draw(ctx.theme.text);
    if (start < line.endByte && end > line.beginByte) {
        const auto a = std::max(start, line.beginByte) - line.beginByte;
        const auto b = std::min(end, line.endByte) - line.beginByte;
        for (const auto& part : line.run.selectionRects(a, b)) {
            RectF mark{left + static_cast<float>(part.x0 / ctx.scale), top,
                       static_cast<float>(part.width() / ctx.scale), h};
            ctx.fill(p, mark, ctx.theme.selection);
            p.pushClip(ctx.physical(mark));
            draw(ctx.theme.onSelection);
            p.popClip();
        }
    }
    if (states.focused && !hasSelection() && i == lineAt(caret_)) {
        const float x = left + line.run.caretX26_6(caret_ - line.beginByte) / (64.f * ctx.scale);
        ctx.fill(p, {x, top, 1, h}, ctx.theme.text);
    }
}

std::size_t WrappedTextView::byteAt(float x, float y) const
{
    const float localX = x - bounds.x - padding;
    const float localY = y - bounds.y - padding + offset();
    return std::min(value.size(), layout_.hitTest(localX * scale_, localY * scale_));
}

std::size_t WrappedTextView::lineAt(std::size_t byte) const
{
    const auto& lines = layout_.lines;
    auto next = std::upper_bound(lines.begin(), lines.end(), byte,
                                 [](auto pos, const auto& line) { return pos < line.beginByte; });
    return next == lines.begin() ? 0 : next - lines.begin() - 1;
}

void WrappedTextView::moveCaret(std::size_t byte, bool extend)
{
    byte = std::min(byte, value.size());
    const float h = lineHeight();
    const float top = padding + lineAt(byte) * h;
    if (top < offset())
        scrollTo(top - padding);
    else if (top + h > offset() + bounds.height)
        scrollTo(top + h + padding - bounds.height);
    select(extend ? anchor_ : byte, byte);
}

CursorShape WrappedTextView::cursorShape() const
{
    return CursorShape::Text;
}

void WrappedTextView::onCancel()
{
    selecting_ = false;
    ScrollArea::onCancel();
}

bool WrappedTextView::onPointer(const PointerButtonEvent& e, UiContext& ctx)
{
    ensureWrapped(ctx);
    if (ScrollArea::onPointer(e, ctx))
        return true;
    if (e.button != MouseButton::Left)
        return false;
    selecting_ = e.pressed;
    if (selecting_) {
        const auto byte = byteAt(e.x, e.y);
        select(e.mods & ModShift ? anchor_ : byte, byte);
    }
    return true;
}

bool WrappedTextView::onMove(const PointerMoveEvent& e, UiContext& ctx)
{
    ensureWrapped(ctx);
    if (!selecting_)
        return ScrollArea::onMove(e, ctx);
    moveCaret(byteAt(e.x, e.y), true);
    return true;
}

bool WrappedTextView::onKey(const KeyEvent& e, UiContext& ctx)
{
    if (!e.pressed)
        return false;
    const bool ctrl = e.mods & (ModCtrl | ModSuper);
    const bool extend = e.mods & ModShift;
    if (ctrl && e.key == Key::A) {
        select(0, value.size());
        return true;
    }
    if (ctrl && e.key == Key::C && hasSelection()) {
        ctx.copy(selectedText());
        return true;
    }
    ensureWrapped(ctx);
    if (layout_.lines.empty())
        return false;
    const auto i = lineAt(caret_);
    const auto& line = layout_.lines[i];
    switch (e.key) {
    case Key::Left: moveCaret(nuski::gfx::prevGrapheme(value, caret_), extend); break;
    case Key::Right: moveCaret(nuski::gfx::nextGrapheme(value, caret_), extend); break;
    case Key::Up:
    case Key::Down: {
        const double x = line.run.caretX26_6(caret_ - line.beginByte) / 64.;
        const double y = (i + (e.key == Key::Up ? -0.5 : 1.5)) * layout_.lineHeight;
        moveCaret(layout_.hitTest(x, y), extend);
        break;
    }
    case Key::Home: moveCaret(ctrl ? 0 : line.beginByte, extend); break;
    case Key::End: moveCaret(ctrl ? value.size() : line.endByte, extend); break;
    default: return ScrollArea::onKey(e, ctx);
    }
    return true;
}

namespace {
nuski::gfx::FontFace systemFont()
{
    const auto font = nuski::gfx::defaultSystemFont();
    if (font) {
        auto face = nuski::gfx::FontFace::loadFile(font->path, font->face_index);
        if (face)
            return std::move(*face);
    }
    throw std::runtime_error("Unable to load the system font");
}

bool monospaceFamily(std::string_view family)
{
    constexpr std::string_view hints[]{"Mono", "Courier", "Consolas", "Menlo", "Console",
                                       "Code", "Inconsolata", "Fixed"};
    return std::ranges::any_of(hints, [family](auto hint) {
        return family.find(hint) != std::string_view::npos;
    });
}

bool hasFixedAdvance(const nuski::gfx::FontFace& face)
{
    const auto narrow = face.glyphId(U'i');
    const auto wide = face.glyphId(U'W');
    return narrow && wide && face.glyphMetrics(narrow).advance == face.glyphMetrics(wide).advance;
}

std::optional<nuski::gfx::FontFace> systemMonospaceFont()
{
    auto fonts = nuski::gfx::discoverSystemFonts();
    std::erase_if(fonts, [](const auto& font) {
        return font.names.italic || !monospaceFamily(font.names.family);
    });
    std::ranges::stable_sort(fonts, {}, [](const auto& font) {
        return std::abs(static_cast<int>(font.names.weight) - 400);
    });
    for (const auto& font : fonts) {
        auto face = nuski::gfx::FontFace::loadFile(font.path, font.face_index);
        if (face && hasFixedAdvance(*face))
            return face;
    }
    return std::nullopt;
}

nuski::ThemeTokens themeFor(bool dark)
{
    return Appearance::toThemeTokens(Appearance::themedPalette(Appearance::defaultLightPalette(), dark));
}
} // namespace

std::unique_ptr<WindowSession> WindowSession::createNative(nuski::EventLoop& loop, Config config,
                                                           Policy policy)
{
    config.renderer = policy;
    return std::unique_ptr<WindowSession>(
        new WindowSession(loop, Window::createNative(config, loop), policy, querySystemTheme().dark));
}

std::unique_ptr<WindowSession> WindowSession::createHeadless(nuski::EventLoop& loop, Config config)
{
    config.renderer = Policy::Software;
    return std::unique_ptr<WindowSession>(
        new WindowSession(loop, Window::createHeadless(config, loop), config.renderer, false));
}

WindowSession::WindowSession(nuski::EventLoop& loop, std::unique_ptr<Window> window, Policy policy,
                             bool dark)
    : window_(std::move(window))
    , context_(systemFont(), themeFor(dark), &loop)
{
    if (!window_)
        throw std::runtime_error("Unable to create window");
    static const auto icon = nuski::gfx::decodePng(WhodisResources::appIconPng());
    if (icon)
        window_->setIcon({&*icon, 1});
    static const auto monospace = systemMonospaceFont();
    if (monospace)
        context_.setMonospaceFont(*monospace);
    presenter_ = nuski::gpu::createPresenter(window_->surfaceHandle(), policy, window_.get());
    if (!presenter_)
        throw std::runtime_error("Unable to create presenter");
    context_.window = window_.get();
    context_.presenter = presenter_.get();
    const nuski::WeakRef weak(*this);
    window_->setEventCallback([weak](const InputEvent& event) {
        weak.invoke([&](WindowSession& session) { session.input(event); });
    });
    window_->setPlatformEventCallback([weak](const PlatformEvent& event) {
        weak.invoke([&](WindowSession& session) { session.platform(event); });
    });
    requestFrame();
}

WindowSession::~WindowSession()
{
    detachLifetime();
    window_->setEventCallback({});
    window_->setPlatformEventCallback({});
}

void WindowSession::input(const InputEvent& event)
{
    if (std::holds_alternative<CloseEvent>(event)) {
        if (onClose)
            context_.loop->post(nuski::WeakRef(*this), [](WindowSession& session) {
                auto callback = session.onClose;
                if (callback)
                    callback();
            });
        return;
    }
    if (std::holds_alternative<PaintEvent>(event)) {
        renderFrame();
        return;
    }
    context_.dispatch(root_, event);
    requestFrame();
}

void WindowSession::platform(const PlatformEvent& event)
{
    context_.dispatch(root_, event);
    if (auto* theme = std::get_if<ThemeChangedEvent>(&event))
        context_.theme = themeFor(theme->dark);
    if (auto* state = std::get_if<WindowStateEvent>(&event)) {
        minimized_ = state->minimized;
        if (minimized_)
            pending_ = false;
    }
    requestFrame();
}

void WindowSession::requestFrame()
{
    if (pending_ || minimized_ || window_->isClosed())
        return;
    pending_ = true;
    window_->requestFrame();
}

bool WindowSession::renderFrame()
{
    pending_ = false;
    const auto width = window_->physicalWidth(), height = window_->physicalHeight();
    const float scale = window_->scale();
    if (minimized_ || !width || !height || window_->isClosed())
        return false;
    if (width != width_ || height != height_ || scale != scale_) {
        if (!presenter_->resize(width, height, scale))
            return false;
        width_ = width;
        height_ = height;
        scale_ = scale;
    }
    frame_.clear();
    context_.RenderFrame(root_, frame_, window_->logicalWidth(), window_->logicalHeight(), scale);
    return presenter_->present(frame_, context_.glyphs.atlas, context_.sprites.atlas,
                               UiContext::rgba(context_.theme.window)).ok;
}
