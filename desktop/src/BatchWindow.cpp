#include "BatchWindow.h"

#include "EngineClient.h"
#include "SettingsStore.h"

#include <algorithm>
#include <cmath>
#include <fstream>

#include <nuski/core/fs.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
constexpr int maximumTargets = 1000;
constexpr auto geometryKey = "batch/geometry";
using Model = BatchTableModel;

bool validGeometry(double width, double height)
{
    const WindowSession::Config config;
    return width >= config.minWidth && height >= config.minHeight && width <= 16384 && height <= 16384;
}

WindowSession::Config batchConfig()
{
    WindowSession::Config config;
    config.title = "Whodis Batch Lookup";
    config.appId = "net.cyberbrand.whodis";
    config.width = 1050;
    config.height = 720;
    const auto saved = SettingsStore().getValue(geometryKey);
    const auto* size = saved ? asArray(*saved) : nullptr;
    if (size && size->size() == 2) {
        const auto width = asNumber(size->front()).value_or(0);
        const auto height = asNumber(size->back()).value_or(0);
        if (validGeometry(width, height)) {
            config.width = static_cast<std::uint32_t>(width);
            config.height = static_cast<std::uint32_t>(height);
        }
    }
    return config;
}

bool hasReport(const Object& item)
{
    const auto* report = getObject(item, "report");
    return report && !report->empty();
}

std::vector<int> retryableRows(const Model& model)
{
    std::vector<int> indices;
    for (int index = 0; index < model.sourceRowCount(); ++index) {
        const auto* report = getObject(model.itemAtSource(index), "report");
        const auto* errors = report ? getArray(*report, "errors") : nullptr;
        if (errors && !errors->empty())
            indices.push_back(index);
    }
    return indices;
}

int batchNumber(const Object& object, std::string_view key)
{
    const double number = getNumberOr(object, key, -1);
    return number >= 0 && number <= maximumTargets && std::trunc(number) == number
        ? static_cast<int>(number) : -1;
}

std::string exportFormat(const std::string& path)
{
    const auto name = toLowerAscii(path);
    for (const auto* ext : {".tsv", ".ndjson", ".json"}) {
        if (name.ends_with(ext))
            return ext + 1;
    }
    return "csv";
}

std::filesystem::path filePath(const std::string& utf8)
{
    return std::u8string(utf8.begin(), utf8.end());
}
} // namespace

BatchWindowHost::BatchWindowHost(nuski::EventLoop& loop, EngineClient* engine,
                                 BatchWindow::Options options, Array providers, bool headless)
    : session_(headless ? WindowSession::createHeadless(loop, batchConfig())
                        : WindowSession::createNative(loop, batchConfig()))
{
    view_ = &session_->root().emplace<BatchWindow>(engine, std::move(options), std::move(providers));
    session_->onClose = [weak = nuski::WeakRef(*this)] { weak.invoke(&BatchWindowHost::close); };
}

BatchWindowHost::~BatchWindowHost()
{
    detachLifetime();
    close();
}

void BatchWindowHost::close()
{
    if (!session_)
        return;
    view_->cancelLookup();
    auto& window = session_->window();
    const auto width = window.logicalWidth();
    const auto height = window.logicalHeight();
    if (validGeometry(width, height)) {
        SettingsStore settings;
        settings.setValue(geometryKey, Array{static_cast<int>(width), static_cast<int>(height)});
        settings.flush();
    }
    view_ = nullptr;
    session_.reset();
}

BatchWindow::BatchWindow(EngineClient* engine, Options currentOptions, Array linkProviders)
    : FlexBox(Direction::Column, 4), currentOptions_(std::move(currentOptions))
{
    semanticId = "batchWindow";
    accessibleName = "Whodis Batch Lookup";
    buildToolbar();
    buildBody();
    setInvestigationLinkProviders(linkProviders);
    if (engine)
        connectEngine(*engine);
    updateControls();
}

BatchWindow::~BatchWindow()
{
    detachLifetime();
    if (!activeRequest_.empty() && !cancelRequested_)
        engine_.invoke([this](EngineClient& engine) { engine.cancel(activeRequest_); });
}

void BatchWindow::setInvestigationLinkProviders(const Array& providers)
{
    result_->setInvestigationLinkProviders(providers);
    requestFrame();
}

void BatchWindow::paintChildren(nuski::gfx::Painter& painter, UiContext& ctx)
{
    const auto saved = ctx.theme;
    const std::array backgrounds{saved.surfaceSunken, saved.surface, saved.window, saved.surfaceRaised};
    ctx.theme.textMuted = nuski::ensureContrastOnAll(saved.textMuted, backgrounds);
    ctx.theme.textDisabled = nuski::ensureContrastOnAll(saved.textDisabled, backgrounds);
    ctx.theme.textSecondary = nuski::ensureContrastOnAll(saved.textSecondary, backgrounds);
    FlexBox::paintChildren(painter, ctx);
    ctx.theme = saved;
}

void BatchWindow::buildToolbar()
{
    auto& bar = emplace<FlexBox>(Direction::Row, 6, 6);
    bar.wrap = true;
    bar.flexShrink = 0;
    bar.align = Align::Center;
    const nuski::WeakRef weak(*this);
    auto button = [&](const char* id, const char* text, auto action, ButtonVariant variant = ButtonVariant::Tonal) {
        auto& control = bar.emplace<Button>(text, variant);
        control.semanticId = id;
        keep(control.clicked.connect(weak, action));
        return &control;
    };
    import_ = button("batchImport", "Import…", &BatchWindow::importTargets);
    bar.emplace<Label>("Mode");
    mode_ = &bar.emplace<DynamicComboBox>();
    mode_->semanticId = "batchMode";
    mode_->accessibleName = "Mode";
    mode_->tooltip = "Every mode uses the same operation engine as the main window.";
    mode_->preferred.width = 152;
    mode_->setOptions({"Registration", "DNS Inventory", "DNS Compare", "Diagnose", "Investigate"},
                      {"registration", "dns.inventory", "dns.compare", "diagnose", "investigate"});
    bar.emplace<Label>("Jobs");
    workers_ = &bar.emplace<SpinBox>(1, 32, 4);
    workers_->semanticId = "batchJobs";
    workers_->accessibleName = "Jobs";
    workers_->preferred.width = 100;
    workers_->tooltip = "Concurrent lookups";
    start_ = button("batchStart", "Start", &BatchWindow::startLookup, ButtonVariant::Primary);
    cancel_ = button("batchCancel", "Cancel", &BatchWindow::cancelLookup, ButtonVariant::Danger);
    retry_ = button("batchRetry", "Retry Failed", &BatchWindow::retryFailed);
    export_ = button("batchExport", "Export…", &BatchWindow::exportResults);

    auto& search = bar.emplace<LineEdit>();
    search.semanticId = "batchSearch";
    search.accessibleName = "Filter results";
    search.clearable = true;
    search.placeholder = "Filter target, registrar, or summary…";
    search.preferred.width = 286;
    keep(search.changed.connect(weak, [](BatchWindow& self, const std::string& text) {
        self.model_.setSearchText(text);
        self.refreshTable(false);
    }));
    statusFilter_ = &bar.emplace<DynamicComboBox>();
    statusFilter_->semanticId = "batchStatusFilter";
    statusFilter_->accessibleName = "Filter by status";
    statusFilter_->preferred.width = 118;
    statusFilter_->setOptions({"All", "OK", "Partial", "Error", "Pending"},
                              {"-1", std::to_string(Model::OkStatus), std::to_string(Model::PartialStatus),
                               std::to_string(Model::ErrorStatus), std::to_string(Model::PendingStatus)});
    keep(statusFilter_->changed.connect(weak, [](BatchWindow& self, std::size_t) {
        self.model_.setStatusFilter(std::stoi(self.statusFilter_->currentData()));
        self.refreshTable(false);
    }));
    privacyRedact_ = &bar.emplace<CheckBox>("Privacy-redact export");
    privacyRedact_->semanticId = "batchPrivacyRedact";
    privacyRedact_->tooltip = "Remove contact and other privacy-sensitive details from exported results.";
}

void BatchWindow::buildBody()
{
    auto& split = emplace<Splitter>(Direction::Column, 0.60f);
    split.semanticId = "batchSplitter";
    split.flexGrow = 1;
    auto& top = split.emplace<FlexBox>(Direction::Column, 4);
    targets_ = &top.emplace<TextEdit>();
    targets_->semanticId = "batchTargets";
    targets_->monospace = true;
    targets_->accessibleName = "Batch targets";
    targets_->placeholder = "One domain, IP, ASN, or URL per line\nBlank lines and lines beginning with # are ignored.";
    targets_->preferred.height = targets_->maxSize.height = 140;
    progress_ = &top.emplace<ProgressBar>();
    progress_->semanticId = "batchProgress";
    progress_->accessibleName = "Lookup progress";
    progress_->flexShrink = 0;

    std::vector<DataGridView::ColumnConfig> columns;
    for (int i = 0; i < Model::ColumnCount; ++i)
        columns.push_back({std::string(Model::headerText(i)), 1, 0, 56, true, i == Model::DnsRecordsColumn});
    table_ = &top.emplace<DataGridView>(std::move(columns));
    table_->semanticId = "batchResultsTable";
    table_->accessibleName = "Batch results";
    table_->flexGrow = 1;
    table_->setSelectionMode(DataGridView::SelectionMode::RowsSingle);
    table_->setExternalSort(true);
    table_->configurePersistence("batch/resultsTable", {5, 3, 4, 4, 3, 4, 3, 5});
    result_ = &split.emplace<ResultWidget>();
    result_->semanticId = "batchResult";
    status_ = &emplace<StatusBar>();
    status_->semanticId = "batchStatus";
    status_->flexShrink = 0;

    const nuski::WeakRef weak(*this);
    keep(table_->selectionChanged.connect(weak, [](BatchWindow& self) {
        if (self.rebuilding_)
            return;
        const auto row = self.table_->currentRow();
        self.selectedSource_ = row == DataGridView::none ? -1
            : self.model_.sourceIndexForVisibleRow(static_cast<int>(row));
        self.showSelectedResult();
    }));
    keep(table_->sortChanged.connect(weak, [](BatchWindow& self, std::size_t column, SortOrder order) {
        if (self.rebuilding_ || !self.activeRequest_.empty())
            return;
        self.sortColumn_ = order == SortOrder::None ? -1 : static_cast<int>(column);
        self.sortOrder_ = order;
        self.model_.setSort(self.sortColumn_, order == SortOrder::Ascending);
        self.refreshTable(false);
    }));
}

void BatchWindow::connectEngine(EngineClient& engine)
{
    engine_ = nuski::WeakRef(engine);
    const nuski::WeakRef weak(*this);
    keep(engine.engineReady.connect(weak, [](BatchWindow& self, const std::string& version, int, const Array& providers) {
        self.setInvestigationLinkProviders(providers);
        self.updateControls();
        if (self.status_->segmentText("message").empty())
            self.status("Engine " + version + " ready");
    }));
    keep(engine.engineUnavailable.connect(weak, [](BatchWindow& self, const std::string& message) {
        self.token_.clear();
        self.pendingRawRequests_.clear();
        if (!self.activeRequest_.empty())
            self.finishLookup(self.cancelRequested_, message);
        self.updateControls();
        self.status(message);
    }));
    keep(engine.responseReceived.connect(weak, &BatchWindow::handleResponse));
    keep(engine.requestFailed.connect(weak, &BatchWindow::handleFailure));
    keep(engine.progressReceived.connect(weak, &BatchWindow::handleProgress));
    keep(engine.itemReceived.connect(weak, &BatchWindow::handleItem));
}

void BatchWindow::requestFrame()
{
    if (auto* ctx = contextPtr(); ctx && ctx->window)
        ctx->window->requestFrame();
}

void BatchWindow::status(std::string message)
{
    status_->setSegment("message", std::move(message));
    requestFrame();
}

void BatchWindow::updateControls()
{
    int protocol = 0;
    engine_.invoke([&](EngineClient& engine) { protocol = engine.protocolVersion(); });
    const bool busy = !activeRequest_.empty();
    start_->visible = !busy;
    start_->states.enabled = !busy && protocol != 0;
    cancel_->visible = progress_->visible = busy;
    mode_->states.enabled = workers_->states.enabled = import_->states.enabled = !busy;
    targets_->readOnly = busy;
    export_->states.enabled = start_->states.enabled && !token_.empty();
    retry_->states.enabled = export_->states.enabled && !retryableRows(model_).empty();
    privacyRedact_->states.enabled = protocol >= 6;
    if (protocol < 6)
        privacyRedact_->setChecked(false);
    requestFrame();
}

void BatchWindow::setSorting(bool enabled)
{
    rebuilding_ = true;
    auto columns = table_->columns();
    for (auto& column : columns) {
        column.sortable = enabled;
        column.width = 0; // Let the grid restore saved widths or recompute them from weights.
    }
    table_->setColumns(std::move(columns));
    model_.setSort(enabled ? sortColumn_ : -1, sortOrder_ == SortOrder::Ascending);
    if (enabled && sortColumn_ >= 0)
        table_->sortByColumn(sortColumn_, sortOrder_);
    rebuilding_ = false;
}

void BatchWindow::refreshTable(bool preserveScroll)
{
    std::vector<DataGridView::Row> rows;
    rows.reserve(model_.visibleRowCount());
    for (int row = 0; row < model_.visibleRowCount(); ++row) {
        auto& cells = rows.emplace_back().cells;
        cells.reserve(Model::ColumnCount);
        for (int col = 0; col < Model::ColumnCount; ++col)
            cells.push_back({std::string(model_.cellText(row, col)), std::string(model_.cellTooltip(row, col))});
    }

    // setRows clears selection synchronously. Resolve it only after the new mapping is installed.
    rebuilding_ = true;
    const auto offset = table_->offset();
    table_->setRows(std::move(rows));
    if (preserveScroll)
        table_->scrollTo(offset);
    const int visible = model_.visibleRowForSourceIndex(selectedSource_);
    if (visible >= 0)
        table_->selectRow(visible);
    else if (selectedSource_ >= 0) {
        selectedSource_ = -1;
        result_->clearResult();
    }
    rebuilding_ = false;
    requestFrame();
}

Object BatchWindow::lookupOptions() const
{
    Object params = currentOptions_ ? currentOptions_() : Object{};
    if (resultMode_ != "investigate")
        params.erase("investigation");
    else if (getNumber(params, "timeout_ms") == 15000)
        params["timeout_ms"] = 30000;
    params["operation"] = resultMode_;
    params["workers"] = static_cast<int>(workers_->value());
    return params;
}

void BatchWindow::startLookup()
{
    if (!start_->states.enabled || !engine_.alive())
        return;
    auto targets = splitAscii(targets_->text(), '\n', true, true);
    std::erase_if(targets, [](const auto& line) { return line.starts_with('#'); });
    if (targets.empty()) {
        status("Add at least one target.");
        return;
    }
    if (targets.size() > maximumTargets) {
        status("Desktop batches support at most 1000 targets. Use the CLI streaming formats for larger jobs.");
        return;
    }
    resultMode_ = mode_->currentData();
    token_.clear();
    selectedSource_ = -1;
    result_->clearResult();
    model_.setTargets(targets);
    run(targets);
}

void BatchWindow::retryFailed()
{
    if (!retry_->states.enabled || !engine_.alive())
        return;
    Strings targets;
    activeReplaceIndices_ = retryableRows(model_);
    for (int index : activeReplaceIndices_) {
        targets.push_back(getStringOr(model_.itemAtSource(index), "input"));
        model_.markPending(index);
    }
    if (!targets.empty())
        run(targets);
}

void BatchWindow::run(const Strings& targets)
{
    cancelRequested_ = false;
    pendingRawRequests_.clear();
    total_ = static_cast<int>(targets.size());
    progress_->setProgress(0);
    setSorting(false);
    refreshTable(false);

    auto params = lookupOptions();
    params["targets"] = makeStringArray(targets);
    const auto count = std::to_string(total_);
    if (activeReplaceIndices_.empty()) {
        status("Running " + mode_->currentText() + " for " + count + " targets…");
    } else {
        params["base_token"] = token_;
        params["replace_indices"] = Array(activeReplaceIndices_.begin(), activeReplaceIndices_.end());
        status("Retrying " + count + " failed target(s)…");
    }
    engine_.invoke([&](EngineClient& engine) { activeRequest_ = engine.request("run", params); });
    updateControls();
}

void BatchWindow::cancelLookup()
{
    if (activeRequest_.empty() || cancelRequested_)
        return;
    cancelRequested_ = true;
    engine_.invoke([this](EngineClient& engine) { engine.cancel(activeRequest_); });
    status("Canceling batch…");
}

void BatchWindow::handleProgress(const Object& payload)
{
    if (activeRequest_.empty() || getString(payload, "request_id") != activeRequest_)
        return;
    const int completed = batchNumber(payload, "completed");
    if (completed >= 0) {
        progress_->setProgress(static_cast<float>(std::min(completed, total_)) / total_);
        requestFrame();
    }
}

void BatchWindow::handleItem(const Object& notification)
{
    const auto* payload = notification.contains("request_id") ? &notification : getObject(notification, "params");
    if (!payload || activeRequest_.empty() || getString(*payload, "request_id") != activeRequest_)
        return;
    const int streamed = batchNumber(*payload, "index");
    const auto* item = getObject(*payload, "item");
    if (!item || streamed < 0 || streamed >= total_)
        return;
    const int source = activeReplaceIndices_.empty() ? streamed : activeReplaceIndices_[streamed];
    model_.setItem(source, *item);
    refreshTable();
    handleProgress(*payload);
    if (source == selectedSource_)
        showSelectedResult();
}

void BatchWindow::handleResponse(const std::string& id, const std::string& method, const Value& value)
{
    const auto* response = asObject(value);
    if (!response)
        return;
    if (method == "run" && !activeRequest_.empty() && id == activeRequest_)
        complete(*response);
    else if (method == "raw")
        receiveRaw(id, *response);
    else if (method == "export")
        writeExport(id, *response);
}

void BatchWindow::handleFailure(const std::string& id, const std::string& method, const std::string& message)
{
    if (method == "run" && !activeRequest_.empty() && id == activeRequest_) {
        finishLookup(cancelRequested_, message);
    } else if (method == "raw") {
        auto request = pendingRawRequests_.extract(id);
        if (request && request.mapped().token == token_ && request.mapped().index == selectedSource_)
            status(message);
    } else if (method == "export" && pendingExports_.erase(id)) {
        warning("Could not export", message);
    }
}

void BatchWindow::complete(const Object& response)
{
    pendingRawRequests_.clear();
    token_ = getStringOr(response, "token");
    const bool canceled = cancelRequested_ || getBoolOr(response, "canceled");
    std::vector<Object> items;
    if (const auto* values = getArray(response, "items")) {
        items.reserve(values->size());
        for (const auto& value : *values) {
            const auto* item = asObject(value);
            items.push_back(item ? *item : Object{});
        }
    }
    if (canceled && items.size() < static_cast<std::size_t>(model_.sourceRowCount())) {
        // A short cancellation response must not discard queued or already streamed rows.
        const bool retrySubset = !activeReplaceIndices_.empty() && items.size() <= activeReplaceIndices_.size();
        for (std::size_t i = 0; i < items.size(); ++i) {
            const int source = retrySubset ? activeReplaceIndices_[i] : static_cast<int>(i);
            if (hasReport(items[i]))
                model_.setItem(source, std::move(items[i]));
        }
    } else {
        model_.setItems(std::move(items));
    }
    finishLookup(canceled);
}

void BatchWindow::finishLookup(bool canceled, const std::string& error)
{
    model_.settlePending(canceled, error);
    activeRequest_.clear();
    activeReplaceIndices_.clear();
    setSorting(true);
    if (model_.visibleRowForSourceIndex(selectedSource_) < 0 || !hasReport(model_.itemAtSource(selectedSource_))) {
        selectedSource_ = -1;
        for (int i = 0; i < model_.sourceRowCount(); ++i) {
            if (hasReport(model_.itemAtSource(i)) && model_.visibleRowForSourceIndex(i) >= 0) {
                selectedSource_ = i;
                break;
            }
        }
    }
    refreshTable();
    updateControls();
    showSelectedResult();
    const auto failed = std::to_string(model_.errorCount());
    const int partial = model_.partialCount();
    if (!error.empty())
        status(error);
    else if (canceled)
        status("Batch canceled.");
    else if (partial)
        status("Batch complete: " + failed + " failed, " + std::to_string(partial) + " partial.");
    else
        status("Batch complete: " + failed + " failures.");
}

void BatchWindow::showSelectedResult()
{
    const auto& item = model_.itemAtSource(selectedSource_);
    if (hasReport(item)) {
        result_->setReportItem(item);
        if (resultMode_ == "dns.inventory")
            result_->showDNSTab();
        requestRawIfNeeded();
    } else {
        result_->clearResult();
    }
    requestFrame();
}

void BatchWindow::requestRawIfNeeded()
{
    if (!activeRequest_.empty() || token_.empty() || !model_.needsRawFetch(selectedSource_))
        return;
    for (const auto& [id, pending] : pendingRawRequests_) {
        if (pending.token == token_ && pending.index == selectedSource_)
            return;
    }
    engine_.invoke([this](EngineClient& engine) {
        if (engine.isReady()) {
            auto id = engine.request("raw", {{"token", token_}, {"index", selectedSource_}});
            pendingRawRequests_[id] = {token_, selectedSource_};
        }
    });
}

void BatchWindow::receiveRaw(const std::string& id, const Object& response)
{
    const auto pending = pendingRawRequests_.extract(id);
    if (!pending || token_ != pending.mapped().token || getString(response, "token") != token_)
        return;
    const int index = pending.mapped().index;
    const auto* sources = getArray(response, "raw_sources");
    if (!sources || batchNumber(response, "index") != index || !model_.needsRawFetch(index))
        return;
    model_.setRawSources(index, *sources);
    if (selectedSource_ == index) {
        result_->setRawSources(*sources);
        requestFrame();
    }
}

std::string BatchWindow::pickFile(bool save)
{
    nuski::window::FileDialogOptions options;
    options.title = save ? "Export batch results" : "Import targets";
    if (save) {
        options.defaultName = "whodis-results.csv";
        options.filters = {{"CSV table", {"csv"}}, {"Tab-separated text", {"tsv"}},
                           {"NDJSON", {"ndjson"}}, {"JSON", {"json"}}};
    } else {
        options.filters = {{"Text files", {"txt"}}, {"All files", {"*"}}};
    }
    if (auto picker = save ? saveFile_ : openFile_)
        return picker(options);
    auto* ctx = contextPtr();
    if (!ctx)
        return {};
    if (save)
        return nuski::window::saveFileDialog(ctx->window, options).value_or("");
    auto paths = nuski::window::openFileDialog(ctx->window, options);
    return paths.empty() ? "" : paths.front();
}

void BatchWindow::importTargets()
{
    if (!activeRequest_.empty())
        return;
    const nuski::WeakRef guard(*this);
    const auto path = pickFile(false);
    if (!guard.alive() || path.empty() || !activeRequest_.empty())
        return;
    std::ifstream file(filePath(path));
    std::string text, line;
    while (std::getline(file, line)) {
        if (line.ends_with('\r'))
            line.pop_back();
        text += line;
        if (!file.eof())
            text += '\n';
    }
    if (!file.eof() || file.bad()) {
        warning("Could not import", "Unable to read " + path);
        return;
    }
    targets_->setText(std::move(text));
}

void BatchWindow::exportResults()
{
    if (!export_->states.enabled || !engine_.alive())
        return;
    const auto token = token_;
    const nuski::WeakRef guard(*this);
    const auto path = pickFile(true);
    if (!guard.alive() || path.empty() || token != token_ || !export_->states.enabled)
        return;
    engine_.invoke([&](EngineClient& engine) {
        Object params{{"token", token}, {"format", exportFormat(path)}};
        if (privacyRedact_->states.checked && engine.protocolVersion() >= 6)
            params["privacy_redact"] = true;
        pendingExports_[engine.request("export", params)] = path;
    });
}

void BatchWindow::writeExport(const std::string& id, const Object& response)
{
    auto pending = pendingExports_.extract(id);
    if (!pending)
        return;
    const auto& path = pending.mapped();
    const auto* content = JsonUtil::find(response, "content");
    std::string error = "Missing export content.";
    if (!content || !isString(*content)
        || !nuski::core::AtomicFile::write(filePath(path), *asString(*content), &error, true)) {
        warning("Could not export", error);
        return;
    }
    status("Exported " + path);
}

void BatchWindow::warning(const std::string& title, const std::string& message)
{
    status(title + ": " + message);
    auto* stack = OverlayStack::ancestor(*this);
    auto* ctx = contextPtr();
    if (!stack || !ctx)
        return;
    auto dialog = std::make_unique<ModalDialog>(title);
    dialog->accessibleName = title;
    dialog->semanticId = "batchWarning";
    dialog->body.emplace<Label>(message).wordWrap = true;
    auto& ok = dialog->buttonBar.emplace<Button>("OK", ButtonVariant::Primary);
    ok.semanticId = "batchWarningOk";
    dialog->keep(ok.clicked.connect(nuski::WeakRef(*dialog), [stack, ctx](ModalDialog& self) {
        if (stack->top() == &self)
            stack->close(*ctx);
    }));
    stack->push(std::move(dialog), *ctx);
}
