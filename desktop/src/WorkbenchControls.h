#pragma once

#include <nuski/ui/overlays.h>
#include <nuski/ui/scroll_area.h>
#include <nuski/ui/semantics.h>
#include <nuski/ui/text_controls.h>

class DynamicComboBox final : public nuski::ui::ComboBox {
public:
    DynamicComboBox();
    void setOptions(std::vector<std::string> labels, std::vector<std::string> data = {},
                    std::size_t selected = 0);
    std::string currentText() const;
    std::string currentData() const;
    std::size_t count() const { return options_.size(); }
    bool selectByData(std::string_view data);
    void clear();

private:
    std::vector<std::string> data_;
};

class EditableComboBox final : public nuski::ui::FlexBox {
    nuski::ui::LineEdit& edit_;
    std::vector<std::string> options_;
public:
    EditableComboBox();
    nuski::ui::LineEdit& lineEdit() { return edit_; }
    const nuski::ui::LineEdit& lineEdit() const { return edit_; }
    const std::string& text() const { return edit_.text(); }
    void setText(std::string text) { edit_.setText(std::move(text)); }
    void setOptions(std::vector<std::string> options) { options_ = std::move(options); }
    void open();
    nuski::Signal<>& enterPressed;
    nuski::Signal<std::string>& changed;
};

class ClosableTabBar final : public nuski::ui::Widget {
public:
    ClosableTabBar();
    std::size_t addTab(std::string title, std::string tooltip = {}, bool closable = true);
    void removeTab(std::size_t);
    void setTabTitle(std::size_t, std::string);
    void setTabTooltip(std::size_t, std::string);
    void select(std::size_t);
    std::size_t currentIndex() const { return current_; }
    std::size_t tabCount() const { return tabs_.size(); }
    bool overflow() const { return total_ > bounds.width; }
    nuski::Signal<std::size_t> changed, closeRequested;

    nuski::gfx::SizeF measure(float, float) override;
    void arrange(nuski::gfx::RectF) override;
    void paint(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    bool onPointer(const nuski::window::PointerButtonEvent&, nuski::ui::UiContext&) override;
    bool onMove(const nuski::window::PointerMoveEvent&, nuski::ui::UiContext&) override;
    bool onKey(const nuski::window::KeyEvent&, nuski::ui::UiContext&) override;

private:
    struct Tab {
        std::string title, tooltip;
        bool closable;
        float start = 0, width = 0;
    };
    void layoutTabs();
    void reveal();
    float available() const;
    std::size_t tabAt(float x) const;
    std::vector<Tab> tabs_;
    std::size_t current_ = std::string::npos;
    float total_ = 0, scroll_ = 0;
};

class WrappedTextView final : public nuski::ui::ScrollArea {
public:
    explicit WrappedTextView(std::string text = {});
    bool monospace = false;
    const std::string& text() const { return value; }
    void setText(std::string);
    std::string selectedText() const;
    bool hasSelection() const { return anchor_ != caret_; }
    void clearSelection();
    nuski::Signal<> selectionChanged;
    std::optional<nuski::ui::A11yTextInfo> semanticTextInfo() const override;
    nuski::gfx::SizeF measure(float, float) override;
    void paint(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    bool onPointer(const nuski::window::PointerButtonEvent&, nuski::ui::UiContext&) override;
    bool onMove(const nuski::window::PointerMoveEvent&, nuski::ui::UiContext&) override;
    bool onKey(const nuski::window::KeyEvent&, nuski::ui::UiContext&) override;
    void onCancel() override;
    nuski::window::CursorShape cursorShape() const override;

private:
    float contentHeight(float, float) override;
    nuski::gfx::RectF contentRect() const;
    void ensureWrapped(nuski::ui::UiContext&);
    void wrap(nuski::ui::UiContext&, float width);
    float lineHeight() const { return static_cast<float>(layout_.lineHeight / scale_); }
    void paintLine(nuski::gfx::Painter&, nuski::ui::UiContext&, std::size_t, float);
    std::size_t byteAt(float x, float y) const;
    std::size_t lineAt(std::size_t byte) const;
    void select(std::size_t anchor, std::size_t caret);
    void moveCaret(std::size_t byte, bool extend);
    nuski::gfx::ParagraphLayout layout_;
    float wrapWidth_ = -1, scale_ = 1;
    std::uint64_t fontRevision_ = 0;
    std::size_t anchor_ = 0, caret_ = 0;
    bool selecting_ = false;
};

class WindowSession final : public nuski::WeakAnchor {
public:
    using Config = nuski::window::WindowConfig;
    using Policy = nuski::window::RendererPolicy;
    static std::unique_ptr<WindowSession> createNative(nuski::EventLoop&, Config,
                                                      Policy = Policy::HybridAuto);
    static std::unique_ptr<WindowSession> createHeadless(nuski::EventLoop&, Config = {});
    ~WindowSession();

    nuski::window::Window& window() { return *window_; }
    nuski::ui::UiContext& context() { return context_; }
    nuski::ui::OverlayStack& root() { return root_; }
    void requestFrame();
    bool renderFrame();
    std::function<void()> onClose;

private:
    WindowSession(nuski::EventLoop&, std::unique_ptr<nuski::window::Window>, Policy, bool dark);
    void input(const nuski::window::InputEvent&);
    void platform(const nuski::window::PlatformEvent&);

    // Reverse destruction releases widgets, context and presenter before the surface.
    std::unique_ptr<nuski::window::Window> window_;
    std::unique_ptr<nuski::window::Presenter> presenter_;
    nuski::ui::UiContext context_;
    nuski::ui::OverlayStack root_;
    nuski::gfx::DrawList frame_;
    std::uint32_t width_ = 0, height_ = 0;
    float scale_ = 0;
    bool pending_ = false, minimized_ = false;
};
