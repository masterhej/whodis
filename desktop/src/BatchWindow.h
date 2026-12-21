#pragma once

#include "BatchTableModel.h"
#include "ResultWidget.h"

#include <nuski/ui/app_chrome.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/rich_controls.h>

class EngineClient;

class BatchWindow final : public nuski::ui::FlexBox {
public:
    using Options = std::function<JsonUtil::Object()>;
    using FilePicker = std::function<std::string(const nuski::window::FileDialogOptions&)>;

    explicit BatchWindow(EngineClient* engine, Options currentOptions = {},
                         JsonUtil::Array linkProviders = {});
    ~BatchWindow() override;

    void setInvestigationLinkProviders(const JsonUtil::Array& providers);
    void setOpenFilePicker(FilePicker picker) { openFile_ = std::move(picker); }
    void setSaveFilePicker(FilePicker picker) { saveFile_ = std::move(picker); }

    void importTargets();
    void startLookup();
    void retryFailed();
    void cancelLookup();
    void exportResults();

private:
    using Object = JsonUtil::Object;
    using Strings = std::vector<std::string>;
    struct PendingRaw {
        std::string token;
        int index;
    };

    void buildToolbar();
    void buildBody();
    void paintChildren(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    void connectEngine(EngineClient&);
    void updateControls();
    void status(std::string message);
    void requestFrame();
    void warning(const std::string& title, const std::string& message);
    std::string pickFile(bool save);
    Object lookupOptions() const;
    void run(const Strings& targets);
    void handleItem(const Object& notification);
    void handleProgress(const Object& payload);
    void handleResponse(const std::string& id, const std::string& method, const JsonUtil::Value&);
    void handleFailure(const std::string& id, const std::string& method, const std::string& message);
    void complete(const Object& response);
    void finishLookup(bool canceled, const std::string& error = {});
    void setSorting(bool enabled);
    void refreshTable(bool preserveScroll = true);
    void showSelectedResult();
    void requestRawIfNeeded();
    void receiveRaw(const std::string& id, const Object& response);
    void writeExport(const std::string& id, const Object& response);

    nuski::WeakRef<EngineClient> engine_;
    Options currentOptions_;
    FilePicker openFile_, saveFile_;
    nuski::ui::Button *import_, *start_, *cancel_, *retry_, *export_;
    DynamicComboBox *mode_, *statusFilter_;
    nuski::ui::SpinBox* workers_;
    nuski::ui::CheckBox* privacyRedact_;
    nuski::ui::TextEdit* targets_;
    nuski::ui::ProgressBar* progress_;
    DataGridView* table_;
    ResultWidget* result_;
    nuski::ui::StatusBar* status_;

    BatchTableModel model_;
    std::string activeRequest_, token_, resultMode_;
    std::vector<int> activeReplaceIndices_;
    std::map<std::string, std::string> pendingExports_;
    std::map<std::string, PendingRaw> pendingRawRequests_;
    int selectedSource_ = -1, total_ = 0;
    int sortColumn_ = -1;
    nuski::ui::SortOrder sortOrder_ = nuski::ui::SortOrder::None;
    bool rebuilding_ = false, cancelRequested_ = false;
};

// Keep the host alive alongside the main window. A native close releases the session.
class BatchWindowHost final : public nuski::WeakAnchor {
public:
    BatchWindowHost(nuski::EventLoop& loop, EngineClient* engine, BatchWindow::Options options = {},
                    JsonUtil::Array providers = {}, bool headless = false);
    ~BatchWindowHost();
    WindowSession* session() const { return session_.get(); }
    BatchWindow* view() const { return view_; }
    void close();

private:
    std::unique_ptr<WindowSession> session_;
    BatchWindow* view_ = nullptr;
};
