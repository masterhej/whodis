#pragma once

#include "DataGridView.h"
#include "ReportFormat.h"
#include "WorkbenchControls.h"

#include <array>
#include <functional>
#include <map>

class ResultWidget final : public nuski::ui::Widget {
public:
    ResultWidget();

    void clearResult();
    void setItem(const JsonUtil::Object& item);
    void setReportItem(const JsonUtil::Object& item);
    void setInvestigationLinkProviders(const JsonUtil::Array& providers);
    void showDNSTab();
    void setRawSources(const JsonUtil::Array& sources);
    std::string fullResultText() const;
    std::string selectionText() const;
    bool hasSelection() const;
    std::string currentTarget() const;
    std::string currentRawSource() const;
    bool hasRawSource() const;
    int dnsRowCount() const;
    int relatedRowCount() const;
    std::string activeTabName() const;
    std::vector<std::string> visibleTabNames() const;

    nuski::Signal<const std::string&, const std::string&> pivotRequested;
    nuski::Signal<const std::string&> investigateRequested;
    nuski::Signal<> selectionAvailabilityChanged;

    struct MenuItem {
        std::string label; // Empty for separators.
        std::function<void()> trigger{};
        std::vector<MenuItem> children{};
    };
    std::vector<MenuItem> contextMenuItems(DataGridView&, std::size_t row, std::size_t column);

    nuski::gfx::SizeF measure(float, float) override;
    void arrange(nuski::gfx::RectF) override;
    bool onPointer(const nuski::window::PointerButtonEvent&, nuski::ui::UiContext&) override;

private:
    enum Tab : std::size_t {
        Overview, Stack, Research, Related, DNS, Compare, Delegation, Services,
        Findings, Errors, Contacts, Raw, TabCount
    };
    using Menu = std::vector<MenuItem>;

    DataGridView& makeGrid(Widget&, std::string id, std::string key,
                           std::vector<DataGridView::ColumnConfig> columns);
    void buildPages();
    void buildStack();
    void buildResearch();
    void buildRaw();
    void showReport(Tab initial);
    bool selectTab(Tab);
    void populateStack(const JsonUtil::Object&);
    void updateStackDetails();
    void populateResearch(const JsonUtil::Object&);
    std::string researchUrl() const;
    void openLink(const std::string&);
    void activateFinding(std::size_t row);
    void populateRaw(const JsonUtil::Array&);
    DataGridView* selectionGrid() const;
    WrappedTextView* focusedText() const;
    Menu pivotActions(const std::string& target);
    MenuItem copyAction(std::string label, std::string text);
    void showMenu(Menu, nuski::gfx::RectF anchor);

    nuski::ui::StackBox& pages_;
    nuski::ui::FlexBox& reportPage_;
    ClosableTabBar& tabs_;
    nuski::ui::StackBox& views_;
    WrappedTextView& findingEvidence_;
    std::array<DataGridView*, Raw> grids_{};
    std::vector<Tab> visibleTabs_;
    DataGridView* lastSelection_ = nullptr;
    WrappedTextView* detailTitle_ = nullptr;
    WrappedTextView* detailSummary_ = nullptr;
    DataGridView* evidence_ = nullptr;
    nuski::ui::Button* openResearch_ = nullptr;
    nuski::ui::Button* copyResearch_ = nullptr;
    DynamicComboBox* rawSource_ = nullptr;
    WrappedTextView* rawText_ = nullptr;
    JsonUtil::Object item_;
    std::map<std::string, std::string> purposes_;
};
