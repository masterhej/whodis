#include "MainWindow.h"

#include "Appearance.h"
#include "CommandPaletteDialog.h"
#include "CompareDialog.h"
#include "ExternalLinks.h"
#include "SettingsStore.h"
#include "SnapshotAuditDialog.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <sstream>

#include <nuski/core/fs.h>

using namespace nuski::ui;
using namespace JsonUtil;

namespace {
constexpr auto geometryKey = "main/geometry";
constexpr auto defaultResolver = "Advanced default";

bool validSize(double width, double height)
{
    return width >= 640 && width <= 16384 && height >= 480 && height <= 16384
        && std::trunc(width) == width && std::trunc(height) == height;
}

WindowSession::Config mainConfig()
{
    WindowSession::Config config;
    config.title = "Whodis";
    config.appId = "net.cyberbrand.whodis";
    config.width = 900;
    config.height = 640;
    config.minWidth = 640;
    config.minHeight = 480;
    const auto saved = SettingsStore().getValue(geometryKey);
    const auto* size = saved ? asArray(*saved) : nullptr;
    if (size && size->size() == 2) {
        const auto width = asNumber(size->front()).value_or(0);
        const auto height = asNumber(size->back()).value_or(0);
        if (validSize(width, height)) {
            config.width = static_cast<unsigned>(width);
            config.height = static_cast<unsigned>(height);
        }
    }
    return config;
}

bool dnssecEnabled(const Object& options)
{
    const auto* dns = getObject(options, "dns");
    const auto* edns = dns ? getObject(*dns, "edns") : nullptr;
    return edns && getBoolOr(*edns, "dnssec");
}

class QueryEdit final : public LineEdit {
public:
    nuski::Signal<> selectionChanged;

    bool onKey(const KeyEvent& event, UiContext& ctx) override
    {
        // Let the window shortcuts handle history and selection across controls.
        if (event.pressed && event.mods == nuski::window::ModAlt && (event.key == Key::Left || event.key == Key::Right))
            return false;
        if (event.pressed && event.mods == nuski::window::ModCtrl && event.key == Key::C) {
            // A programmatic select() may not have been followed by a layout pass.
            selectionChanged.emit();
            return false;
        }
        const bool handled = LineEdit::onKey(event, ctx);
        selectionChanged.emit();
        return handled;
    }

    bool onPointer(const PointerButtonEvent& event, UiContext& ctx) override
    {
        const bool handled = LineEdit::onPointer(event, ctx);
        selectionChanged.emit();
        return handled;
    }

    bool onMove(const PointerMoveEvent& event, UiContext& ctx) override
    {
        const bool handled = LineEdit::onMove(event, ctx);
        selectionChanged.emit();
        return handled;
    }

    void onFocus(bool focused) override
    {
        LineEdit::onFocus(focused);
        selectionChanged.emit();
    }
};

class Chip final : public Button {
public:
    explicit Chip(std::string text) : Button(std::move(text)) { role = SemanticRole::Toggle; }
    void setChecked(bool checked)
    {
        states.checked = checked;
        variant = checked ? ButtonVariant::Primary : ButtonVariant::Tonal;
    }
    void activate(UiContext& ctx) override
    {
        if (states.enabled) {
            setChecked(!states.checked);
            Button::activate(ctx);
        }
    }
};

class PolicyBanner final : public FlexBox {
public:
    PolicyBanner() : FlexBox(Direction::Row, 6, 6) { align = Align::Center; }
    void paint(Painter& painter, UiContext& ctx) override
    {
        ctx.fill(painter, bounds, Appearance::fromHex("#ffdd87"), 4);
    }
};

class PolicyText final : public Label {
public:
    PolicyText() : Label("Warning — private network access or insecure HTTP is allowed.") { wordWrap = true; }
    void paint(Painter& painter, UiContext& ctx) override
    {
        const auto saved = ctx.theme.text;
        ctx.theme.text = Appearance::fromHex("#382200");
        Label::paint(painter, ctx);
        ctx.theme.text = saved;
    }
};

std::string exportFormat(const std::string& path)
{
    const auto name = toLowerAscii(path);
    if (name.ends_with(".raw.txt")) return "raw";
    if (name.ends_with(".yaml") || name.ends_with(".yml")) return "yaml";
    if (name.ends_with(".ndjson")) return "ndjson";
    if (name.ends_with(".csv")) return "csv";
    if (name.ends_with(".md")) return "markdown";
    if (name.ends_with(".txt")) return "plain";
    return "json";
}
} // namespace

MainWindowHost::MainWindowHost(nuski::EventLoop& loop, bool headless, bool autoStart)
    : session_(headless ? WindowSession::createHeadless(loop, mainConfig())
                        : WindowSession::createNative(loop, mainConfig(), WindowSession::Policy::HybridAuto))
{
    view_ = &session_->root().emplace<MainWindow>(loop, headless, autoStart);
    ExternalLinks::setDefaultHostContext({&session_->root(), &session_->context()});
    session_->onClose = [weak = nuski::WeakRef(*this), &loop] {
        weak.invoke(&MainWindowHost::close);
        loop.quit();
    };
    exit_ = view_->closeRequested.connect([&loop, weak = nuski::WeakRef(*session_)] {
        loop.post(weak, [](WindowSession& session) {
            auto close = session.onClose;
            close();
        });
    });
}

MainWindowHost::~MainWindowHost()
{
    detachLifetime();
    close();
}

void MainWindowHost::close()
{
    if (!session_)
        return;
    ExternalLinks::setDefaultHostContext({});
    auto& window = session_->window();
    const auto width = window.logicalWidth(), height = window.logicalHeight();
    if (validSize(width, height)) {
        SettingsStore settings;
        settings.setValue(geometryKey, Array{static_cast<int>(width), static_cast<int>(height)});
        settings.flush();
    }
    view_ = nullptr;
    session_.reset();
}

struct MainWindow::Tab {
    struct Entry {
        std::string target, operation, token, rawRequest;
        Object item;
    };
    ResultWidget* result;
    std::string target, operation, request;
    std::vector<Entry> history;
    int position = -1;
    std::vector<std::string> types{"A", "AAAA"};
    std::string customTypes, resolver = defaultResolver;
    bool expanded = false, dnssec = false, ip = false;
};

MainWindow::MainWindow(nuski::EventLoop& loop, bool headlessWindows, bool autoStart)
    : FlexBox(Direction::Column, 4, 4), loop_(loop), headlessWindows_(headlessWindows), engine_(loop)
{
    semanticId = "mainWindow";
    accessibleName = "Whodis";
    if (auto options = SettingsStore().getAdvancedOptions(); options && isObject(*options))
        advanced_.setOptions(*asObject(*options));
    defaultDNSSEC_ = dnssecEnabled(advanced_.options());
    advanced_.setEngineClient(&engine_);
    buildMenus();
    buildToolbar();
    buildQuery();
    buildDNS();
    buildWarning();
    tabs_ = &emplace<ClosableTabBar>();
    tabs_->semanticId = "investigationTabs";
    pages_ = &emplace<StackBox>();
    pages_->flexGrow = 1;
    status_ = &emplace<StatusBar>();
    status_->semanticId = "mainStatus";
    status_->flexShrink = 0;
    const nuski::WeakRef weak(*this);
    keep(tabs_->changed.connect(weak, &MainWindow::activateTab));
    keep(tabs_->closeRequested.connect(weak, &MainWindow::closeTab));
    keep(advanced_.accepted.connect(weak, &MainWindow::acceptOptions));
    connectEngine();
    newTab();
    if (autoStart)
        engine_.start();
}

MainWindow::~MainWindow()
{
    detachLifetime();
    if (validation_)
        loop_.cancelTimer(validation_);
    for (auto& tab : investigations_)
        cancel(*tab);
    batches_.clear();
    if (help_.isOpen())
        help_.closeWindow();
}

void MainWindow::arrange(RectF box)
{
    FlexBox::arrange(box);
    if (!shortcutsBound_ && contextPtr()) {
        shortcutsBound_ = true;
        actions_.bindShortcuts(*contextPtr());
        contextPtr()->focus(target_);
    }
    updateSelection();
}

void MainWindow::paintChildren(Painter& painter, UiContext& ctx)
{
    const auto saved = ctx.theme;
    const std::array backgrounds{saved.surfaceSunken, saved.surface, saved.window, saved.surfaceRaised};
    ctx.theme.textMuted = nuski::ensureContrastOnAll(saved.textMuted, backgrounds);
    ctx.theme.textDisabled = nuski::ensureContrastOnAll(saved.textDisabled, backgrounds);
    ctx.theme.textSecondary = nuski::ensureContrastOnAll(saved.textSecondary, backgrounds);
    FlexBox::paintChildren(painter, ctx);
    ctx.theme = saved;
}

void MainWindow::buildMenus()
{
    using namespace nuski::window;
    auto& bar = emplace<MenuBar>(&actions_);
    bar.flexShrink = 0;
    std::vector<std::string> ids;
    auto add = [&](std::string id, std::string label, std::function<void()> trigger,
                   Key key = Key::Unknown, std::string hint = {}, std::uint8_t mods = ModCtrl) {
        ids.push_back(id);
        Action action;
        action.id = std::move(id);
        action.label = std::move(label);
        action.trigger = std::move(trigger);
        action.key = key;
        action.mods = key == Key::Unknown ? 0 : mods;
        action.shortcutHint = std::move(hint);
        actions_.registerAction(std::move(action));
    };
    auto menu = [&](const char* title) {
        bar.addMenu(title, title, ids);
        ids.clear();
    };
    add("newTab", "New Tab", [this] { newTab(); }, Key::T, "Ctrl+T");
    add("closeTab", "Close Tab", [this] { closeTab(tabs_->currentIndex()); }, Key::W, "Ctrl+W");
    add("batch", "Batch Lookup…", [this] { openBatch(); }, Key::B, "Ctrl+B");
    add("saveCurrent", "Save Result…", [this] { saveResult(false); }, Key::S, "Ctrl+S");
    add("saveRedacted", "Save Privacy-Redacted Result…", [this] { saveResult(true); });
    add("exit", "Exit", [this] { closeRequested.emit(); }, Key::Q, "Ctrl+Q");
    menu("File");
    add("copySelectionAction", "Copy Selection", [this] { copy(false); }, Key::C, "Ctrl+C");
    add("copyFullResultAction", "Copy Full Result", [this] { copy(true); });
    add("back", "Back", [this] { navigate(-1); }, Key::Left, "Alt+Left", ModAlt);
    add("forward", "Forward", [this] { navigate(1); }, Key::Right, "Alt+Right", ModAlt);
    menu("Edit");
    add("palette", "Command Palette…", [this] { openPalette(); }, Key::K, "Ctrl+K");
    add("audit", "Snapshots, Diff and Policy Check…", [this] { openAudit(); });
    add("compareTabs", "Compare Tabs Side by Side…", [this] { compareTabs(); });
    add("dns.compare", "Compare DNS Resolvers", [this] { startOperation("dns.compare"); });
    add("dns.trace", "Trace DNS Delegation", [this] { startOperation("dns.trace"); });
    add("dns.transfer", "Authoritative Zone Transfer…", [this] { confirmTransfer(); });
    add("advanced", "Advanced Lookup Options…", [this] {
        auto* stack = OverlayStack::ancestor(*this);
        auto* ctx = contextPtr();
        if (stack && ctx)
            advanced_.open(*stack, *ctx);
    });
    menu("Tools");
    add("help", "Whodis Help", [this] { openHelp(); }, Key::F1, "F1", ModNone);
    auto addLink = [&](const char* id, const char* label, const char* url) {
        add(id, label, [this, url] { ExternalLinks::open(url, {OverlayStack::ancestor(*this), contextPtr()}); });
    };
    addLink("homepage", "Whodis Homepage", "https://cyberbrand.net/whodis/");
    addLink("docs", "Online Documentation", "https://github.com/masterhej/whodis#readme");
    addLink("issue", "Report an Issue…", "https://github.com/masterhej/whodis/issues/new/choose");
    add("about", "About Whodis", [this] {
        message("About Whodis", "Whodis " WHODIS_GUI_VERSION "\nWeb Host Observatory Domain Investigation Suite\n\n"
                "A full, evidence-backed domain investigation suite for registration, DNS, infrastructure, "
                "diagnostics, technology detection, research, and change monitoring.\n\n"
                "MIT © 2026 Aleksandr Oreshkin\nNuski © 2026 Cyber System Technologies LLC, separately licensed. "
                "Unicode/CLDR data is provided under the Unicode License v3.");
    });
    menu("Help");
}

void MainWindow::buildToolbar()
{
    auto& row = emplace<FlexBox>(Direction::Row, 2);
    row.flexShrink = 0;
    row.wrap = true;
    auto add = [&](std::string id, const char* label) {
        auto& button = row.emplace<Button>(label, ButtonVariant::Ghost);
        button.semanticId = "toolbar." + id;
        button.tooltip = actions_.find(id)->shortcutHint;
        toolbar_[id] = &button;
        keep(button.clicked.connect(nuski::WeakRef(actions_), [id](ActionRegistry& actions) { actions.trigger(id); }));
    };
    add("newTab", "New Tab");
    add("back", "Back");
    add("forward", "Forward");
    add("saveCurrent", "Save Result");
    add("copyFullResultAction", "Copy Full Result");
    add("copySelectionAction", "Copy Selection");
    add("advanced", "Advanced");
    keep(actions_.actionChanged.connect(nuski::WeakRef(*this), [](MainWindow& self, const std::string& id) {
        if (auto it = self.toolbar_.find(id); it != self.toolbar_.end())
            it->second->states.enabled = self.actions_.find(id)->enabled;
    }));
}

void MainWindow::buildQuery()
{
    auto& row = emplace<FlexBox>(Direction::Row, 4);
    row.flexShrink = 0;
    row.wrap = true;
    row.align = Align::Center;
    auto& edit = row.emplace<QueryEdit>();
    keep(edit.selectionChanged.connect(nuski::WeakRef(*this), &MainWindow::updateSelection));
    target_ = &edit;
    target_->semanticId = "targetEdit";
    target_->accessibleName = target_->placeholder = "Domain, IP, ASN, or URL";
    target_->clearable = true;
    target_->flexGrow = 1;
    target_->preferred.width = 210;
    const nuski::WeakRef weak(*this);
    keep(target_->changed.connect(weak, [](MainWindow& self, const auto&) { self.scheduleValidation(); }));
    keep(target_->enterPressed.connect(weak, [](MainWindow& self) {
        if (self.lookup_->states.enabled)
            self.startOperation("registration");
    }));
    auto operation = [&](const char* id, const char* label, ButtonVariant variant = ButtonVariant::Tonal) {
        auto& button = row.emplace<Button>(label, variant);
        button.semanticId = id;
        keep(button.clicked.connect(weak, [id](MainWindow& self) { self.startOperation(id); }));
        return &button;
    };
    lookup_ = operation("registration", "Lookup", ButtonVariant::Primary);
    inspect_ = operation("inspect", "Inspect");
    dns_ = &row.emplace<Chip>("DNS Query");
    dns_->semanticId = "dnsQuery";
    keep(dns_->clicked.connect(weak, [](MainWindow& self) { self.dnsBar_->visible = self.dns_->states.checked; }));
    diagnose_ = operation("diagnose", "Diagnose");
    investigate_ = operation("investigate", "Investigate");
    batch_ = &row.emplace<Button>("Batch…");
    batch_->semanticId = "openBatch";
    keep(batch_->clicked.connect(weak, &MainWindow::openBatch));
    cancel_ = &row.emplace<Button>("Cancel", ButtonVariant::Danger);
    cancel_->semanticId = "cancel";
    keep(cancel_->clicked.connect(weak, [](MainWindow& self) {
        if (!self.current_->request.empty())
            self.engine_.cancel(self.current_->request);
    }));
    progress_ = &row.emplace<ProgressBar>();
    progress_->semanticId = "operationProgress";
    progress_->accessibleName = "Operation progress";
    progress_->maxSize.width = 150;
}

void MainWindow::buildDNS()
{
    dnsBar_ = &emplace<FlexBox>(Direction::Column, 4);
    dnsBar_->semanticId = "dnsWorkbench";
    dnsBar_->flexShrink = 0;
    auto& types = dnsBar_->emplace<FlexBox>(Direction::Row, 3);
    for (const std::string name : {"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "HTTPS", "DNSKEY", "DS", "TLSA", "PTR"}) {
        auto& chip = types.emplace<Chip>(name);
        chip.semanticId = "dnsType" + name;
        chip.flexGrow = 1;
        chips_.push_back(&chip);
    }
    auto& options = dnsBar_->emplace<FlexBox>(Direction::Row, 4);
    auto& edit = options.emplace<QueryEdit>();
    keep(edit.selectionChanged.connect(nuski::WeakRef(*this), &MainWindow::updateSelection));
    customTypes_ = &edit;
    customTypes_->semanticId = "dnsCustomTypes";
    customTypes_->accessibleName = customTypes_->placeholder = "Other types, e.g. SRV, SVCB";
    customTypes_->flexGrow = 1;
    resolver_ = &options.emplace<EditableComboBox>();
    resolver_->semanticId = "dnsResolver";
    resolver_->lineEdit().accessibleName = "DNS resolver";
    resolver_->setOptions({defaultResolver, "system", "tls://dns.google", "https://cloudflare-dns.com/dns-query"});
    resolver_->flexGrow = 1;
    dnssec_ = &options.emplace<CheckBox>("DNSSEC");
    dnssec_->semanticId = "dnssecToggle";
    runDNS_ = &options.emplace<Button>("Run", ButtonVariant::Primary);
    runDNS_->semanticId = "runDNS";
    auto run = [](MainWindow& self) {
        if (self.runDNS_->states.enabled)
            self.startOperation("dns.query");
    };
    keep(runDNS_->clicked.connect(nuski::WeakRef(*this), run));
    keep(customTypes_->enterPressed.connect(nuski::WeakRef(*this), run));
}

void MainWindow::buildWarning()
{
    banner_ = &emplace<PolicyBanner>();
    banner_->semanticId = "networkPolicyBanner";
    banner_->flexShrink = 0;
    banner_->visible = advanced_.hasNonDefaultNetworkPolicy();
    banner_->emplace<PolicyText>().flexGrow = 1;
    auto& reset = banner_->emplace<Button>("Reset to Public-Only");
    reset.semanticId = "resetNetworkPolicy";
    reset.flexShrink = 0;
    keep(reset.clicked.connect(nuski::WeakRef(*this), [](MainWindow& self) {
        auto options = self.advanced_.options();
        options.erase("network_policy");
        self.advanced_.setOptions(options);
        self.banner_->visible = self.advanced_.hasNonDefaultNetworkPolicy();
    }));
}

void MainWindow::acceptOptions()
{
    const bool dnssec = dnssecEnabled(advanced_.options());
    if (defaultDNSSEC_ != dnssec)
        dnssec_->setChecked(dnssec);
    defaultDNSSEC_ = dnssec;
    banner_->visible = advanced_.hasNonDefaultNetworkPolicy();
    SettingsStore settings;
    settings.setAdvancedOptions(advanced_.persistentOptions());
    settings.flush();
}

void MainWindow::connectEngine()
{
    const nuski::WeakRef weak(*this);
    keep(engine_.engineReady.connect(weak, [](MainWindow& self, const std::string& version, int, const Array& providers) {
        self.providers_ = providers;
        self.advanced_.setInvestigationLinkProviders(providers);
        for (auto& tab : self.investigations_)
            tab->result->setInvestigationLinkProviders(providers);
        for (auto& batch : self.batches_)
            if (batch->view())
                batch->view()->setInvestigationLinkProviders(providers);
        self.status("Engine " + version + " ready");
        self.scheduleValidation();
    }));
    keep(engine_.engineUnavailable.connect(weak, [](MainWindow& self, const std::string& message) {
        for (auto& tab : self.investigations_) {
            tab->request.clear();
            for (auto& entry : tab->history) {
                entry.token.clear();
                entry.rawRequest.clear();
            }
        }
        self.status(message);
        self.scheduleValidation();
    }));
    keep(engine_.responseReceived.connect(weak, &MainWindow::handleResponse));
    keep(engine_.requestFailed.connect(weak, &MainWindow::handleFailure));
    keep(engine_.progressReceived.connect(weak, [](MainWindow& self, const Object& progress) {
        if (!self.current_->request.empty() && getString(progress, "request_id") == self.current_->request)
            self.status("Lookup complete; preparing result…");
    }));
}

void MainWindow::status(std::string text)
{
    status_->setSegment("message", std::move(text));
    if (auto* ctx = contextPtr(); ctx && ctx->window)
        ctx->window->requestFrame();
}

ResultWidget& MainWindow::currentResult() const
{
    return *current_->result;
}

std::string MainWindow::currentToken() const
{
    if (current_->position < 0 || !current_->request.empty())
        return {};
    return current_->history[current_->position].token;
}

void MainWindow::updateActions()
{
    const bool idle = current_->request.empty();
    const bool ready = idle && engine_.isReady();
    const bool domain = ready && kind_ == "registrable_domain";
    const bool dnsName = domain || (ready && kind_ == "dns_name");
    target_->readOnly = !idle;
    for (auto* button : {lookup_, inspect_, dns_, diagnose_, investigate_})
        button->visible = idle;
    cancel_->visible = progress_->visible = !idle;
    progress_->setIndeterminate(!idle);
    batch_->states.enabled = dns_->states.enabled = dnsBar_->states.enabled = idle;
    lookup_->states.enabled = ready && !kind_.empty() && kind_ != "dns_name";
    inspect_->states.enabled = diagnose_->states.enabled = investigate_->states.enabled = domain;
    runDNS_->states.enabled = dnsName || (ready && kind_ == "ip");
    actions_.setEnabled("dns.compare", dnsName);
    actions_.setEnabled("dns.trace", dnsName);
    actions_.setEnabled("dns.transfer", domain);
    actions_.setEnabled("back", idle && current_->position > 0);
    actions_.setEnabled("forward", idle && std::size_t(current_->position + 1) < current_->history.size());
    actions_.setEnabled("saveCurrent", !currentToken().empty());
    actions_.setEnabled("saveRedacted", !currentToken().empty() && engine_.protocolVersion() >= 6);
    actions_.setEnabled("audit", engine_.isReady() && engine_.protocolVersion() >= 6);
    const auto reports = std::ranges::count_if(investigations_, [](const auto& tab) { return tab->position >= 0; });
    actions_.setEnabled("compareTabs", reports >= 2);
    actions_.setEnabled("copyFullResultAction", !currentResult().currentTarget().empty());
    updateSelection();
    if (auto* ctx = contextPtr(); ctx && ctx->window)
        ctx->window->requestFrame();
}

void MainWindow::updateSelection()
{
    auto* edit = contextPtr() ? dynamic_cast<LineEdit*>(contextPtr()->focused()) : nullptr;
    actions_.setEnabled("copySelectionAction", (edit && edit->anchor() != edit->cursor()) || currentResult().hasSelection());
}

void MainWindow::copy(bool full)
{
    auto* ctx = contextPtr();
    if (!ctx)
        return;
    auto* edit = dynamic_cast<LineEdit*>(ctx->focused());
    std::string text;
    if (!full && edit)
        text = edit->selectedText();
    if (text.empty())
        text = full ? currentResult().fullResultText() : currentResult().selectionText();
    if (!text.empty()) {
        ctx->copy(text);
        status(full ? "Copied full result." : "Copied selection.");
    }
}

void MainWindow::newTab()
{
    auto tab = std::make_unique<Tab>();
    tab->dnssec = defaultDNSSEC_;
    auto& result = pages_->emplace<ResultWidget>();
    tab->result = &result;
    result.setInvestigationLinkProviders(providers_);
    const nuski::WeakRef weak(*this);
    result.keep(result.selectionAvailabilityChanged.connect(weak, &MainWindow::updateActions));
    result.keep(result.investigateRequested.connect(weak, [&result](MainWindow& self, const std::string& target) {
        if (&self.currentResult() == &result && !trimAscii(target).empty())
            self.startOperation("investigate", target);
    }));
    result.keep(result.pivotRequested.connect(weak, &MainWindow::pivot));
    investigations_.push_back(std::move(tab));
    tabs_->select(tabs_->addTab("New investigation"));
    if (contextPtr())
        contextPtr()->focus(target_);
}

void MainWindow::activateTab(std::size_t index)
{
    pages_->active = index;
    auto* incoming = investigations_.at(index).get();
    if (current_ == incoming)
        return;
    if (current_) {
        current_->target = target_->text();
        current_->expanded = dnsBar_->visible;
        current_->resolver = resolver_->text();
        current_->dnssec = dnssec_->states.checked;
        current_->customTypes = customTypes_->text();
        current_->types.clear();
        for (auto* chip : chips_)
            if (chip->states.checked)
                current_->types.push_back(chip->accessibleName);
    }
    current_ = incoming;
    target_->setText(current_->target);
    static_cast<Chip*>(dns_)->setChecked(current_->expanded);
    dnsBar_->visible = current_->expanded;
    resolver_->setText(current_->resolver);
    dnssec_->setChecked(current_->dnssec);
    customTypes_->setText(current_->customTypes);
    for (auto* chip : chips_)
        static_cast<Chip*>(chip)->setChecked(std::ranges::find(current_->types, chip->accessibleName) != current_->types.end());
    status({});
    scheduleValidation();
}

void MainWindow::cancel(Tab& tab)
{
    if (!tab.request.empty())
        engine_.cancel(tab.request);
    for (const auto& entry : tab.history)
        if (!entry.rawRequest.empty())
            engine_.cancel(entry.rawRequest);
}

void MainWindow::closeTab(std::size_t index)
{
    if (index >= investigations_.size())
        return;
    if (investigations_.size() == 1)
        newTab();
    auto& tab = *investigations_[index];
    cancel(tab);
    auto removed = pages_->take(*tab.result);
    if (current_ == &tab)
        current_ = nullptr;
    investigations_.erase(investigations_.begin() + index);
    tabs_->removeTab(index);
    updateActions();
}

void MainWindow::navigate(int delta)
{
    const int pos = current_->position + delta;
    if (!current_->request.empty() || pos < 0 || std::size_t(pos) >= current_->history.size())
        return;
    current_->position = pos;
    const auto& entry = current_->history[pos];
    current_->operation = entry.operation;
    target_->setText(entry.target);
    showEntry(*current_);
    updateActions();
}

void MainWindow::showEntry(Tab& tab)
{
    const auto& entry = tab.history[tab.position];
    const auto index = std::ranges::find(investigations_, &tab, &std::unique_ptr<Tab>::get) - investigations_.begin();
    tabs_->setTabTitle(index, entry.target);
    tabs_->setTabTooltip(index, entry.operation);
    tab.result->setReportItem(entry.item);
}

void MainWindow::pivot(std::string target, std::string operation)
{
    newTab();
    target_->setText(target);
    if (operation == "dns.query") {
        const bool ipv4 = std::ranges::count(target, '.') == 3 && target.find_first_not_of("0123456789.") == std::string::npos;
        setDNSTypes(ipv4 || target.find(':') != std::string::npos);
        static_cast<Chip*>(dns_)->setChecked(true);
        dnsBar_->visible = true;
    }
    startOperation(operation);
}

void MainWindow::scheduleValidation()
{
    if (validation_)
        loop_.cancelTimer(validation_);
    validation_ = 0;
    parseInput_.clear();
    parseRequest_.clear();
    kind_.clear();
    target_->tooltip.clear();
    if (engine_.isReady() && !trimAscii(target_->text()).empty())
        validation_ = loop_.addTimer(250, false, [weak = nuski::WeakRef(*this)] { weak.invoke(&MainWindow::validateTarget); });
    updateActions();
}

void MainWindow::validateTarget()
{
    validation_ = 0;
    parseInput_ = trimAscii(target_->text());
    if (engine_.isReady() && !parseInput_.empty())
        parseRequest_ = engine_.request("parse", {{"input", parseInput_}});
}

void MainWindow::parsed(const Object& result)
{
    parseRequest_.clear();
    const auto input = std::exchange(parseInput_, {});
    if (input.empty() || input != trimAscii(target_->text()) || getString(result, "input") != input)
        return;
    if (auto* subject = getObject(result, "subject"))
        kind_ = getStringOr(*subject, "kind");
    if (current_->ip != (kind_ == "ip"))
        setDNSTypes(kind_ == "ip");
    const auto normalized = getStringOr(result, "normalized", input);
    target_->tooltip = normalized == input ? "" : "Will look up " + normalized;
    if (current_->request.empty())
        status({});
    updateActions();
}

void MainWindow::setDNSTypes(bool ip)
{
    current_->ip = ip;
    for (auto* chip : chips_) {
        const auto& type = chip->accessibleName;
        static_cast<Chip*>(chip)->setChecked(ip ? type == "PTR" : type == "A" || type == "AAAA");
    }
    customTypes_->setText({});
}

bool MainWindow::applyDNSOptions(Object& dns)
{
    std::vector<std::string> types;
    for (auto* chip : chips_)
        if (chip->states.checked)
            types.push_back(chip->accessibleName);
    auto extra = toUpperAscii(customTypes_->text());
    std::ranges::replace(extra, ',', ' ');
    std::istringstream stream(extra);
    for (std::string type; stream >> type;)
        if (std::ranges::find(types, type) == types.end())
            types.push_back(type);
    if (types.empty()) {
        status("Select or enter at least one DNS record type.");
        return false;
    }
    dns["types"] = makeStringArray(types);
    const auto resolver = trimAscii(resolver_->text());
    if (!resolver.empty() && resolver != defaultResolver)
        dns["resolvers"] = Array{resolver};
    dns["edns"] = Object{{"dnssec", dnssec_->states.checked}};
    return true;
}

void MainWindow::startOperation(std::string operation, std::string target)
{
    target = trimAscii(target.empty() ? target_->text() : target);
    if (!engine_.isReady() || target.empty() || !current_->request.empty())
        return;
    auto params = advanced_.options();
    if (operation != "investigate")
        params.erase("investigation");
    else if (getNumberOr(params, "timeout_ms") == 15000)
        params["timeout_ms"] = 30000;
    if (operation == "dns.query" && !applyDNSOptions(ensureObject(params, "dns")))
        return;
    params["targets"] = Array{target};
    params["operation"] = operation;
    current_->request = engine_.request("run", params);
    current_->operation = operation;
    current_->target = target;
    std::erase(recent_, target);
    recent_.insert(recent_.begin(), target);
    if (trimAscii(target_->text()) != target)
        target_->setText(target);
    updateActions();
    if (operation == "investigate")
        status("Profiling the public web stack and infrastructure…");
    else if (operation == "diagnose")
        status("Diagnosing DNS, web, TLS, mail, and services…");
    else if (operation.starts_with("dns."))
        status("Running DNS operation…");
    else
        status("Looking up registration…");
}

void MainWindow::handleResponse(const std::string& id, const std::string& method, const Value& value)
{
    const auto* result = asObject(value);
    if (!result || id.empty())
        return;
    if (method == "parse" && id == parseRequest_) {
        parsed(*result);
    } else if (method == "run") {
        for (auto& tab : investigations_)
            if (tab->request == id)
                return finishRun(*tab, *result);
    } else if (method == "raw") {
        finishRaw(id, *result);
    } else if (method == "export") {
        auto pending = pendingExports_.extract(id);
        if (!pending)
            return;
        const auto* content = JsonUtil::find(*result, "content");
        if (content && isString(*content))
            writeFile(pending.mapped(), *asString(*content));
        else
            saveError("Missing export content.");
    }
}

void MainWindow::handleFailure(const std::string& id, const std::string& method, const std::string& error)
{
    if (id.empty())
        return;
    if (method == "parse" && id == parseRequest_) {
        parseRequest_.clear();
        parseInput_.clear();
        kind_.clear();
        target_->tooltip = error;
        if (current_->request.empty())
            status(error);
        updateActions();
    } else if (method == "run") {
        for (auto& tab : investigations_) {
            if (tab->request != id)
                continue;
            tab->request.clear();
            if (tab.get() == current_)
                status(error);
            updateActions();
            return;
        }
    } else if (method == "raw") {
        finishRaw(id, {}, error);
    } else if (method == "export" && pendingExports_.erase(id)) {
        saveError(error);
    }
}

void MainWindow::finishRun(Tab& tab, const Object& result)
{
    tab.request.clear();
    const auto* items = getArray(result, "items");
    const auto* item = items && !items->empty() ? asObject(items->front()) : nullptr;
    if (!item) {
        if (&tab == current_)
            status("The engine returned no result.");
        updateActions();
        return;
    }
    tab.history.resize(++tab.position);
    auto& entry = tab.history.emplace_back(Tab::Entry{tab.target, tab.operation, getStringOr(result, "token"), {}, *item});
    const auto* raw = getArray(*item, "raw_sources");
    if (!entry.token.empty() && engine_.isReady() && getBoolOr(*item, "raw_omitted")
        && getBoolOr(*item, "raw_available") && (!raw || raw->empty()))
        entry.rawRequest = engine_.request("raw", {{"token", entry.token}, {"index", 0}});
    showEntry(tab);
    if (&tab == current_) {
        const auto* report = getObject(*item, "report");
        const auto* errors = report ? getArray(*report, "errors") : nullptr;
        status(errors && !errors->empty()
            ? "Operation complete with " + std::to_string(errors->size()) + " partial error(s)." : "Operation complete.");
    }
    updateActions();
}

void MainWindow::finishRaw(const std::string& id, const Object& payload, const std::string& error)
{
    for (auto& tab : investigations_) {
        auto found = std::ranges::find(tab->history, id, &Tab::Entry::rawRequest);
        if (found == tab->history.end())
            continue;
        found->rawRequest.clear();
        const bool shown = found - tab->history.begin() == tab->position;
        if (!error.empty()) {
            if (shown && tab.get() == current_)
                status(error);
            return;
        }
        const auto* sources = getArray(payload, "raw_sources");
        if (!sources || found->token.empty() || getStringOr(payload, "token", found->token) != found->token)
            return;
        found->item["raw_sources"] = *sources;
        found->item["raw_omitted"] = false;
        if (shown)
            tab->result->setRawSources(*sources);
        updateActions();
        return;
    }
}

void MainWindow::saveResult(bool redact)
{
    auto* ctx = contextPtr();
    if (!OverlayStack::ancestor(*this) || !ctx || (!saveFile_ && !ctx->window))
        return;
    const auto token = currentToken();
    if (token.empty() || (redact && engine_.protocolVersion() < 6))
        return;
    nuski::window::FileDialogOptions options;
    options.title = "Save Whodis result";
    options.defaultName = currentResult().currentTarget() + ".json";
    options.filters = {{"JSON", {"json"}}, {"NDJSON", {"ndjson"}}, {"CSV", {"csv"}},
                       {"YAML", {"yaml", "yml"}}, {"Markdown", {"md"}}, {"Plain text", {"txt"}}};
    if (!redact && currentResult().hasRawSource())
        options.filters.push_back({"Raw response", {"raw.txt"}});
    const nuski::WeakRef guard(*this);
    const auto picker = saveFile_;
    const auto path = picker ? picker(options)
        : nuski::window::saveFileDialog(ctx->window, options).value_or("");
    if (!guard.alive() || path.empty() || token != currentToken())
        return;
    const auto format = exportFormat(path);
    if (format == "raw") {
        if (redact)
            return saveError("Raw responses cannot be privacy-redacted.");
        const auto raw = currentResult().currentRawSource();
        if (raw.empty())
            return saveError("No raw response is available.");
        return writeFile(path, raw);
    }
    Object params{{"token", token}, {"format", format}};
    if (redact)
        params["privacy_redact"] = true;
    pendingExports_[engine_.request("export", params)] = path;
}

void MainWindow::writeFile(const std::string& path, std::string_view content)
{
    std::string error;
    if (!nuski::core::AtomicFile::write(std::u8string(path.begin(), path.end()), content, &error, true))
        return saveError(error);
    status("Saved " + path);
}

void MainWindow::saveError(const std::string& error)
{
    status("Could not save: " + error);
    message("Could not save", error);
}

void MainWindow::message(std::string title, std::string body)
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    auto dialog = std::make_unique<ModalDialog>(title);
    dialog->accessibleName = title;
    dialog->preferred.width = 480;
    dialog->body.emplace<Label>(std::move(body)).wordWrap = true;
    auto& ok = dialog->buttonBar.emplace<Button>("OK", ButtonVariant::Primary);
    dialog->keep(ok.clicked.connect(nuski::WeakRef(*dialog), [stack, ctx](ModalDialog& self) {
        if (stack->top() == &self)
            stack->close(*ctx);
    }));
    stack->push(std::move(dialog), *ctx);
}

namespace {
class TransferPrompt final : public ConfirmDialog {
public:
    TransferPrompt(OverlayStack& stack, UiContext& ctx, std::function<void()> confirm)
        : ConfirmDialog("Attempt zone transfer", "Whodis will ask the authoritative nameservers for a complete "
                        "zone transfer. Most public zones correctly refuse this. Continue?", "Continue")
    {
        keep(finished.connect([this, &stack, &ctx, confirm = std::move(confirm)](bool accepted) {
            auto callback = confirm;
            if (!dismissing_ && stack.top() == this)
                stack.close(ctx);
            if (accepted)
                callback();
        }));
    }

    void onDismiss(UiContext& ctx) override
    {
        // Nuski can emit finished from onDismiss while the stack is already closing.
        dismissing_ = true;
        ConfirmDialog::onDismiss(ctx);
    }

private:
    bool dismissing_ = false;
};
} // namespace

void MainWindow::confirmTransfer()
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    auto confirm = [weak = nuski::WeakRef(*this), target = target_->text()] {
        weak.invoke([&](MainWindow& self) {
            if (self.kind_ == "registrable_domain" && self.target_->text() == target)
                self.startOperation("dns.transfer");
        });
    };
    stack->push(std::make_unique<TransferPrompt>(*stack, *ctx, std::move(confirm)), *ctx);
}

void MainWindow::openBatch()
{
    std::erase_if(batches_, [](const auto& batch) { return !batch->session(); });
    auto options = [weak = nuski::WeakRef(advanced_)] {
        Object current;
        weak.invoke([&](AdvancedDialog& dialog) { current = dialog.options(); });
        return current;
    };
    batches_.push_back(std::make_unique<BatchWindowHost>(loop_, &engine_, options, providers_, headlessWindows_));
}

void MainWindow::openHelp()
{
    if (!(headlessWindows_ ? help_.openHeadlessWindow(loop_) : help_.openWindow(loop_)))
        status("Could not open Whodis Help.");
}

void MainWindow::openPalette()
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    CommandPaletteDialog palette;
    auto addButton = [&](Button* button, std::string label) {
        palette.addCommand(std::move(label), [weak = nuski::WeakRef(*button), ctx = context()] {
            ctx.invoke([&](UiContext& ui) {
                weak.invoke([&](Button& control) {
                    if (control.states.enabled)
                        control.activate(ui);
                });
            });
        }, button->states.enabled && button->visible);
    };
    for (auto* button : {lookup_, inspect_, dns_, diagnose_, investigate_, cancel_})
        addButton(button, button->accessibleName);
    addButton(runDNS_, "Run DNS Query");
    for (const auto& action : actions_.all()) {
        if (action.id != "palette")
            palette.addCommand(action.label, [weak = nuski::WeakRef(actions_), id = action.id] {
                weak.invoke([&](ActionRegistry& registry) { registry.trigger(id); });
            }, action.enabled);
    }
    for (const auto& target : recent_) {
        palette.addCommand("Recent · " + target, [weak = nuski::WeakRef(*this), target] {
            weak.invoke([&](MainWindow& self) {
                auto* ui = self.contextPtr();
                if (!ui || !OverlayStack::ancestor(self))
                    return;
                if (!self.current_->request.empty())
                    self.newTab();
                self.target_->setText(target);
                ui->focus(self.target_);
            });
        });
    }
    palette.run(*stack, *ctx);
}

void MainWindow::openAudit()
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    SnapshotAuditDialog::open(*stack, *ctx, &engine_, currentToken(),
        [weak = nuski::WeakRef(*this)](const auto& target, const auto& operation) {
            weak.invoke([&](MainWindow& self) { self.pivot(target, operation); });
        });
}

void MainWindow::compareTabs()
{
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    std::vector<Object> items;
    std::size_t selected = 0;
    for (const auto& tab : investigations_) {
        if (tab->position < 0)
            continue;
        if (tab.get() == current_)
            selected = items.size();
        items.push_back(tab->history[tab->position].item);
    }
    if (items.size() >= 2)
        CompareDialog::open(*stack, *ctx, std::move(items), selected);
}
