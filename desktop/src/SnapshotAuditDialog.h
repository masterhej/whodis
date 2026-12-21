#pragma once

#include "JsonUtil.h"
#include "WorkbenchControls.h"

#include <functional>
#include <utility>

class DataGridView;
class EngineClient;
class ResultWidget;

class SnapshotAuditDialog final : public nuski::ui::ModalDialog {
public:
    using PivotCallback = std::function<void(const std::string&, const std::string&)>;
    using FilePicker = std::function<std::string()>;

    static SnapshotAuditDialog& open(nuski::ui::OverlayStack&, nuski::ui::UiContext&,
                                     EngineClient*, std::string token, PivotCallback onPivot = {});
    nuski::Signal<const std::string&, const std::string&> pivotRequested;
    void setOpenPickerForTesting(FilePicker picker) { openPicker_ = std::move(picker); }
    void setSavePickerForTesting(FilePicker picker) { savePicker_ = std::move(picker); }
    void onDismiss(nuski::ui::UiContext&) override;

private:
    SnapshotAuditDialog(nuski::ui::OverlayStack&, nuski::ui::UiContext&, EngineClient*,
                        std::string, PivotCallback);
    void paintChildren(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    void buildSnapshots();
    void buildDiff();
    void buildCheck();
    nuski::ui::Button& action(nuski::ui::Widget&, std::string id, std::string caption,
                              void (SnapshotAuditDialog::*)());
    void pivot(std::string target, std::string operation);
    void refresh();
    void saveSnapshot();
    void showSnapshot();
    void removeSnapshot();
    void exportSnapshot();
    void importSnapshot();
    void runDiff();
    void loadPolicy();
    void runCheck();
    std::string pickFile(std::string title, nuski::window::FileFilter filter, std::string defaultName = {});

    void cancelPending();
    void begin(const std::function<std::string(EngineClient&)>& send, bool live = false);
    bool finishRequest(const std::string& id, const std::string& status);
    void complete(const std::string& id, const std::string& method, const JsonUtil::Value&);
    void populateList(const JsonUtil::Array&);
    void snapshotChanged();
    void populateReports(const JsonUtil::Array&);
    void showReport();
    void displayDiff(const JsonUtil::Object&);
    void displayCheck(const JsonUtil::Object&);

    nuski::ui::OverlayStack& stack_;
    nuski::ui::UiContext& ctx_;
    nuski::WeakRef<EngineClient> engine_;
    nuski::ScopedConnection close_;
    std::string token_, requestId_, exportPath_;
    bool pendingLiveDiff_ = false;
    PivotCallback onPivot_;
    FilePicker openPicker_, savePicker_;

    ClosableTabBar& tabs_;
    nuski::ui::StackBox& pages_;
    nuski::ui::Label& status_;
    nuski::ui::LineEdit* label_;
    DynamicComboBox *snapshot_, *report_;
    nuski::ui::Button *show_, *export_, *remove_;
    JsonUtil::Array reports_;
    ResultWidget* result_;
    DynamicComboBox *before_, *after_;
    nuski::ui::CheckBox *live_, *allow_;
    DataGridView* diff_;
    DynamicComboBox *source_, *against_, *scrutiny_;
    nuski::ui::TextEdit* policy_;
    DataGridView* checks_;
};
