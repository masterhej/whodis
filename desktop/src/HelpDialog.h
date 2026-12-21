#pragma once

#include "DataGridView.h"
#include "ExternalLinks.h"
#include "WorkbenchControls.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nuski/core/event_loop.h>
#include <nuski/core/signal.h>
#include <nuski/ui/controls.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/layout.h>
#include <nuski/ui/rich_controls.h>
#include <nuski/ui/scroll_area.h>
#include <nuski/ui/text_controls.h>

class HelpDialog : public nuski::ui::FlexBox {
public:
    using LinkOpenHandler = std::function<void(std::string_view)>;

    explicit HelpDialog();

    int topicCount() const;
    std::string currentTitle() const;
    std::string currentTopicId() const;
    void setSearchText(std::string text);
    std::string contentPlainText() const;
    void saveState();
    void saveState(std::uint32_t width, std::uint32_t height);

    nuski::Signal<> closeRequested;

    static std::vector<nuski::ui::TextSpan> markdownToTextSpans(
        std::string_view markdown, LinkOpenHandler openHttpsLink = {});

    void arrange(nuski::gfx::RectF box) override;
    bool onKey(const nuski::window::KeyEvent& event, nuski::ui::UiContext& context) override;

private:
    struct Topic {
        std::string id;
        std::string title;
        std::string summary;
        std::string body;
    };

    static constexpr std::size_t noTopic = std::string::npos;

    void buildLayout();
    bool loadTopics();
    void restoreSelection();
    void filterTopics(const std::string& text);
    void rebuildTopicRows();
    void showSelectedTopic();
    void selectVisibleRow(std::size_t row);
    std::size_t currentCatalogIndex() const;
    std::size_t visibleRowForTopic(std::string_view id) const;
    bool topicMatches(const Topic& topic, std::string_view needle) const;
    void setContentSpans(std::vector<nuski::ui::TextSpan> spans);
    void showPlainMessage(std::string text);
    void openLink(std::string_view url);
    ExternalLinks::HostContext hostContext();
    void focusSearch();
    void installShortcuts(nuski::ui::UiContext& context);

    nuski::ui::LineEdit* search_ = nullptr;
    DataGridView* topics_ = nullptr;
    nuski::ui::ScrollArea* contentScroll_ = nullptr;
    nuski::ui::RichText* content_ = nullptr;
    nuski::ui::Button* closeButton_ = nullptr;
    std::vector<Topic> catalog_;
    std::vector<std::size_t> visibleTopics_;
    std::string needle_;
    std::string selectedTopicId_;
    std::string plainContent_;
    bool rebuildingRows_ = false;
    bool shortcutsInstalled_ = false;
};

class HelpWindow final : public nuski::WeakAnchor {
public:
    static constexpr std::uint32_t defaultWidth = 860;
    static constexpr std::uint32_t defaultHeight = 620;

    HelpWindow() = default;
    ~HelpWindow();

    bool openWindow(nuski::EventLoop& loop);
    bool openHeadlessWindow(nuski::EventLoop& loop);
    void showWindow();
    void closeWindow();
    bool isOpen() const;

    HelpDialog* dialog() { return dialog_; }
    const HelpDialog* dialog() const { return dialog_; }
    WindowSession* session() { return session_.get(); }
    const WindowSession* session() const { return session_.get(); }

private:
    bool open(nuski::EventLoop& loop, bool headless);
    void persistState();

    std::unique_ptr<WindowSession> session_;
    HelpDialog* dialog_ = nullptr;
};
