#pragma once

#include "AdvancedDialog.h"
#include "BatchWindow.h"
#include "EngineClient.h"
#include "HelpDialog.h"

class MainWindow final : public nuski::ui::FlexBox {
public:
    explicit MainWindow(nuski::EventLoop& loop, bool headlessWindows = false, bool autoStart = true);
    ~MainWindow() override;

    EngineClient& engine() { return engine_; }
    nuski::ui::ActionRegistry& actions() { return actions_; }
    AdvancedDialog& advanced() { return advanced_; }
    HelpWindow& helpWindow() { return help_; }
    BatchWindowHost* batchWindow() const { return batches_.empty() ? nullptr : batches_.back().get(); }
    ResultWidget& currentResult() const;
    std::string currentToken() const;
    void setSaveFilePicker(BatchWindow::FilePicker picker) { saveFile_ = std::move(picker); }
    nuski::Signal<> closeRequested;

    void arrange(nuski::gfx::RectF) override;

private:
    using Object = JsonUtil::Object;
    using Button = nuski::ui::Button;
    struct Tab;

    void buildMenus();
    void buildToolbar();
    void buildQuery();
    void buildDNS();
    void buildWarning();
    void connectEngine();
    void paintChildren(nuski::gfx::Painter&, nuski::ui::UiContext&) override;
    void status(std::string);
    void updateActions();
    void updateSelection();
    void copy(bool full);
    void newTab();
    void activateTab(std::size_t);
    void closeTab(std::size_t);
    void cancel(Tab&);
    void navigate(int);
    void showEntry(Tab&);
    void pivot(std::string target, std::string operation);
    void scheduleValidation();
    void validateTarget();
    void parsed(const Object&);
    void setDNSTypes(bool ip);
    bool applyDNSOptions(Object&);
    void startOperation(std::string operation, std::string target = {});
    void confirmTransfer();
    void handleResponse(const std::string&, const std::string&, const JsonUtil::Value&);
    void handleFailure(const std::string&, const std::string&, const std::string&);
    void finishRun(Tab&, const Object&);
    void finishRaw(const std::string&, const Object&, const std::string& error = {});
    void openBatch();
    void openHelp();
    void openPalette();
    void openAudit();
    void compareTabs();
    void acceptOptions();
    void saveResult(bool redact);
    void writeFile(const std::string& path, std::string_view content);
    void message(std::string title, std::string body);
    void saveError(const std::string&);

    nuski::EventLoop& loop_;
    bool headlessWindows_;
    EngineClient engine_;
    AdvancedDialog advanced_;
    HelpWindow help_;
    std::vector<std::unique_ptr<BatchWindowHost>> batches_;
    JsonUtil::Array providers_;
    BatchWindow::FilePicker saveFile_;
    std::map<std::string, std::string> pendingExports_;
    nuski::ui::ActionRegistry actions_;
    std::map<std::string, Button*> toolbar_;
    nuski::ui::LineEdit *target_, *customTypes_;
    Button *lookup_, *inspect_, *dns_, *diagnose_, *investigate_, *batch_, *cancel_, *runDNS_;
    nuski::ui::ProgressBar* progress_;
    nuski::ui::FlexBox *dnsBar_, *banner_;
    std::vector<Button*> chips_;
    EditableComboBox* resolver_;
    nuski::ui::CheckBox* dnssec_;
    ClosableTabBar* tabs_;
    nuski::ui::StackBox* pages_;
    nuski::ui::StatusBar* status_;
    std::vector<std::unique_ptr<Tab>> investigations_;
    Tab* current_ = nullptr;
    std::vector<std::string> recent_;
    nuski::EventLoop::TimerId validation_ = 0;
    std::string parseRequest_, parseInput_, kind_;
    bool shortcutsBound_ = false, defaultDNSSEC_ = false;
};

class MainWindowHost final : public nuski::WeakAnchor {
public:
    explicit MainWindowHost(nuski::EventLoop& loop, bool headless = false, bool autoStart = true);
    ~MainWindowHost();
    MainWindow* view() const { return view_; }
    WindowSession* session() const { return session_.get(); }
    void close();

private:
    std::unique_ptr<WindowSession> session_;
    MainWindow* view_ = nullptr;
    nuski::ScopedConnection exit_;
};
