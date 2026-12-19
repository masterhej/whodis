#include "BatchWindow.h"

#include "BatchTableModel.h"
#include "EngineClient.h"
#include "ResultWidget.h"

#include <QAbstractItemModel>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QSettings>
#include <QSpinBox>
#include <QSplitter>
#include <QStatusBar>
#include <QTableView>
#include <QToolBar>
#include <QVBoxLayout>

#include <utility>

namespace {
constexpr int maximumDesktopBatchTargets = 1000;
}

BatchWindow::BatchWindow(EngineClient *engine, std::function<QJsonObject()> currentOptions, QWidget *parent)
    : QMainWindow(parent)
    , m_engine(engine)
    , m_targets(new QPlainTextEdit(this))
    , m_mode(new QComboBox(this))
    , m_workers(new QSpinBox(this))
    , m_start(new QPushButton(tr("Start"), this))
    , m_cancel(new QPushButton(tr("Cancel"), this))
    , m_retry(new QPushButton(tr("Retry Failed"), this))
    , m_export(new QPushButton(tr("Export…"), this))
    , m_search(new QLineEdit(this))
    , m_statusFilter(new QComboBox(this))
    , m_privacyRedact(new QCheckBox(tr("Privacy-redact export"), this))
    , m_progress(new QProgressBar(this))
    , m_model(new BatchTableModel(this))
    , m_proxy(new BatchFilterProxyModel(this))
    , m_table(new QTableView(this))
    , m_result(new ResultWidget(this))
    , m_currentOptions(std::move(currentOptions))
{
    setWindowTitle(tr("Whodis Batch Lookup"));
    setWindowIcon(QIcon(QStringLiteral(":/icons/whodis.png")));
    resize(1050, 720);
    m_targets->setObjectName(QStringLiteral("batchTargets"));
    m_targets->setPlaceholderText(tr("One domain, IP, ASN, or URL per line\nBlank lines and lines beginning with # are ignored."));
    m_targets->setMaximumHeight(140);
    m_mode->addItem(tr("Registration"), QStringLiteral("registration"));
    m_mode->addItem(tr("DNS Inventory"), QStringLiteral("dns.inventory"));
    m_mode->addItem(tr("DNS Compare"), QStringLiteral("dns.compare"));
    m_mode->addItem(tr("Diagnose"), QStringLiteral("diagnose"));
    m_mode->addItem(tr("Investigate"), QStringLiteral("investigate"));
    m_mode->setToolTip(tr("Every mode uses the same operation engine as the main window."));
    m_workers->setRange(1, 32);
    m_workers->setValue(4);
    m_workers->setToolTip(tr("Concurrent lookups"));
    m_search->setObjectName(QStringLiteral("batchSearch"));
    m_search->setPlaceholderText(tr("Filter target, registrar, or summary…"));
    m_search->setClearButtonEnabled(true);
    m_search->setMaximumWidth(240);
    m_statusFilter->setObjectName(QStringLiteral("batchStatusFilter"));
    m_statusFilter->addItem(tr("All"), -1);
    m_statusFilter->addItem(tr("OK"), BatchTableModel::OkStatus);
    m_statusFilter->addItem(tr("Partial"), BatchTableModel::PartialStatus);
    m_statusFilter->addItem(tr("Error"), BatchTableModel::ErrorStatus);
    m_statusFilter->addItem(tr("Pending"), BatchTableModel::PendingStatus);
    m_privacyRedact->setObjectName(QStringLiteral("batchPrivacyRedact"));
    m_privacyRedact->setToolTip(tr("Remove contact and other privacy-sensitive details from exported results."));

    auto *toolbar = addToolBar(tr("Batch actions"));
    toolbar->setMovable(false);
    auto *importAction = toolbar->addAction(tr("Import…"));
    toolbar->addWidget(new QLabel(tr(" Mode: "), this));
    toolbar->addWidget(m_mode);
    toolbar->addWidget(new QLabel(tr("  Jobs: "), this));
    toolbar->addWidget(m_workers);
    toolbar->addSeparator();
    toolbar->addWidget(m_start);
    toolbar->addWidget(m_cancel);
    toolbar->addWidget(m_retry);
    toolbar->addWidget(m_export);
    toolbar->addSeparator();
    toolbar->addWidget(m_search);
    toolbar->addWidget(m_statusFilter);
    toolbar->addWidget(m_privacyRedact);

    m_proxy->setSourceModel(m_model);
    m_table->setModel(m_proxy);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setSortingEnabled(true);
    m_table->setAlternatingRowColors(true);
    m_table->setObjectName(QStringLiteral("batchResultsTable"));
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setVisible(false);

    auto *splitter = new QSplitter(Qt::Vertical, this);
    auto *top = new QWidget(splitter);
    auto *topLayout = new QVBoxLayout(top);
    topLayout->setContentsMargins(0, 0, 0, 0);
    topLayout->addWidget(m_targets);
    topLayout->addWidget(m_progress);
    topLayout->addWidget(m_table);
    splitter->addWidget(top);
    splitter->addWidget(m_result);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    setCentralWidget(splitter);

    m_progress->setVisible(false);
    m_cancel->setVisible(false);
    m_retry->setEnabled(false);
    m_export->setEnabled(false);
    m_start->setEnabled(m_engine && m_engine->isReady());

    connect(importAction, &QAction::triggered, this, &BatchWindow::importTargets);
    connect(m_start, &QPushButton::clicked, this, &BatchWindow::startLookup);
    connect(m_cancel, &QPushButton::clicked, this, &BatchWindow::cancelLookup);
    connect(m_retry, &QPushButton::clicked, this, &BatchWindow::retryFailed);
    connect(m_export, &QPushButton::clicked, this, &BatchWindow::exportResults);
    connect(m_search, &QLineEdit::textChanged, m_proxy, &BatchFilterProxyModel::setSearchText);
    connect(m_statusFilter, &QComboBox::currentIndexChanged, this, [this] {
        m_proxy->setStatusFilter(m_statusFilter->currentData().toInt());
    });
    connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, &BatchWindow::showSelectedResult);
    connect(m_engine, &EngineClient::engineReady, this, [this](const QString &version, int, const QJsonArray &) {
        if (statusBar()->currentMessage().isEmpty())
            statusBar()->showMessage(tr("Engine %1 ready").arg(version), 3000);
        m_start->setEnabled(true);
    });
    connect(m_engine, &EngineClient::engineUnavailable, this, [this](const QString &message) {
        statusBar()->showMessage(message);
        m_start->setEnabled(false);
        m_token.clear();
        m_pendingRawRequests.clear();
        m_retry->setEnabled(false);
        m_export->setEnabled(false);
    });
    connect(m_engine, &EngineClient::responseReceived, this, &BatchWindow::handleResponse);
    connect(m_engine, &EngineClient::requestFailed, this, &BatchWindow::handleFailure);
    connect(m_engine, &EngineClient::progressReceived, this, &BatchWindow::handleProgress);
    connect(m_engine, &EngineClient::itemReceived, this, &BatchWindow::handleItem);

    QSettings settings;
    restoreGeometry(settings.value(QStringLiteral("batch/geometry")).toByteArray());
}

void BatchWindow::closeEvent(QCloseEvent *event)
{
    if (m_engine && !m_activeRequest.isEmpty())
        m_engine->cancel(m_activeRequest);
    QSettings settings;
    settings.setValue(QStringLiteral("batch/geometry"), saveGeometry());
    QMainWindow::closeEvent(event);
}

void BatchWindow::importTargets()
{
    const QPointer<BatchWindow> guard(this);
    const QString path = QFileDialog::getOpenFileName(this, tr("Import targets"), {}, tr("Text files (*.txt);;All files (*)"));
    if (!guard || path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QMessageBox::warning(this, tr("Could not import"), file.errorString());
        return;
    }
    m_targets->setPlainText(QString::fromUtf8(file.readAll()));
}

QStringList BatchWindow::targetsFromEditor() const
{
    QStringList targets;
    const QStringList lines = m_targets->toPlainText().split('\n');
    for (const QString &line : lines) {
        const QString target = line.trimmed();
        if (!target.isEmpty() && !target.startsWith('#'))
            targets.append(target);
    }
    return targets;
}

void BatchWindow::startLookup()
{
    if (!m_engine || !m_engine->isReady() || !m_activeRequest.isEmpty())
        return;
    const QStringList targets = targetsFromEditor();
    if (targets.isEmpty()) {
        statusBar()->showMessage(tr("Add at least one target."), 5000);
        return;
    }
    beginLookup(targets);
}

QJsonObject BatchWindow::lookupOptions() const
{
    QJsonObject params = m_currentOptions ? m_currentOptions() : QJsonObject();
    if (m_resultMode != QStringLiteral("investigate"))
        params.remove(QStringLiteral("investigation"));
    else if (params.value(QStringLiteral("timeout_ms")).toInt() == 15000)
        params.insert(QStringLiteral("timeout_ms"), 30000);
    params.insert(QStringLiteral("operation"), m_resultMode);
    params.insert(QStringLiteral("workers"), m_workers->value());
    return params;
}

void BatchWindow::beginLookup(const QStringList &targets)
{
    if (targets.size() > maximumDesktopBatchTargets) {
        statusBar()->showMessage(tr("Desktop batches support at most %1 targets. Use the CLI streaming formats for larger jobs.").arg(maximumDesktopBatchTargets), 7000);
        return;
    }
    m_cancelRequested = false;
    m_resultMode = m_mode->currentData().toString();
    m_table->setSortingEnabled(false);
    m_model->setTargets(targets);
    m_activeReplaceIndexes.clear();
    m_token.clear();
    m_pendingRawRequests.clear();
    m_result->clearResult();
    m_progress->setRange(0, targets.size());
    m_progress->setValue(0);
    QJsonArray targetArray;
    for (const QString &target : targets)
        targetArray.append(target);
    QJsonObject params = lookupOptions();
    params.insert(QStringLiteral("targets"), targetArray);
    m_activeRequest = m_engine->request(QStringLiteral("run"), params);
    setBusy(true);
    statusBar()->showMessage(tr("Running %1 for %2 targets…").arg(m_mode->currentText()).arg(targets.size()));
}

void BatchWindow::cancelLookup()
{
    if (m_engine && !m_activeRequest.isEmpty()) {
        m_cancelRequested = true;
        m_engine->cancel(m_activeRequest);
        statusBar()->showMessage(tr("Canceling batch…"));
    }
}

void BatchWindow::retryFailed()
{
    if (!m_engine || !m_engine->isReady() || m_token.isEmpty() || !m_activeRequest.isEmpty())
        return;
    QStringList failed;
    QVector<int> indexes;
    const QVector<QJsonObject> items = m_model->items();
    for (int index = 0; index < items.size(); ++index) {
        const QJsonObject item = items[index];
        if (!item.value(QStringLiteral("report")).toObject().value(QStringLiteral("errors")).toArray().isEmpty()) {
            failed.append(item.value(QStringLiteral("input")).toString());
            indexes.append(index);
        }
    }
    if (!failed.isEmpty())
        beginRetry(failed, indexes);
}

void BatchWindow::beginRetry(const QStringList &targets, const QVector<int> &indexes)
{
    m_cancelRequested = false;
    m_pendingRawRequests.clear();
    m_table->setSortingEnabled(false);
    for (int index : indexes)
        m_model->markPending(index, tr("Queued for retry"));
    m_activeReplaceIndexes = indexes;
    m_progress->setRange(0, targets.size());
    m_progress->setValue(0);
    QJsonArray targetArray;
    QJsonArray replaceIndexes;
    for (const QString &target : targets)
        targetArray.append(target);
    for (int index : indexes)
        replaceIndexes.append(index);
    QJsonObject params = lookupOptions();
    params.insert(QStringLiteral("targets"), targetArray);
    params.insert(QStringLiteral("base_token"), m_token);
    params.insert(QStringLiteral("replace_indices"), replaceIndexes);
    m_activeRequest = m_engine->request(QStringLiteral("run"), params);
    setBusy(true);
    statusBar()->showMessage(tr("Retrying %1 failed target(s)…").arg(targets.size()));
}

void BatchWindow::exportResults()
{
    if (!m_engine || !m_engine->isReady() || m_token.isEmpty() || !m_activeRequest.isEmpty())
        return;
    const QString token = m_token;
    const QString filters = tr("CSV table (*.csv);;Tab-separated text (*.tsv);;NDJSON (*.ndjson);;JSON (*.json)");
    QString selectedFilter;
    const QPointer<BatchWindow> guard(this);
    const QString path = QFileDialog::getSaveFileName(this, tr("Export batch results"), QStringLiteral("whodis-results.csv"), filters, &selectedFilter);
    if (!guard || path.isEmpty() || !m_engine || m_token.isEmpty())
        return;
    QString format = QStringLiteral("csv");
    if (selectedFilter.contains(QStringLiteral("tsv"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".tsv"), Qt::CaseInsensitive))
        format = QStringLiteral("tsv");
    else if (selectedFilter.contains(QStringLiteral("NDJSON"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".ndjson"), Qt::CaseInsensitive))
        format = QStringLiteral("ndjson");
    else if (selectedFilter.contains(QStringLiteral("JSON"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive))
        format = QStringLiteral("json");
    QJsonObject params{{QStringLiteral("token"), token}, {QStringLiteral("format"), format}};
    if (m_privacyRedact->isChecked())
        params.insert(QStringLiteral("privacy_redact"), true);
    const QString id = m_engine->request(QStringLiteral("export"), params);
    m_pendingExports.insert(id, path);
}

void BatchWindow::handleResponse(const QString &id, const QString &method, const QJsonValue &result)
{
    if (method == QStringLiteral("run") && id == m_activeRequest) {
        m_pendingRawRequests.clear();
        const QJsonObject response = result.toObject();
        m_token = response.value(QStringLiteral("token")).toString();
        const QJsonArray items = response.value(QStringLiteral("items")).toArray();
        QVector<QJsonObject> parsed(items.size());
        for (int index = 0; index < items.size(); ++index)
            parsed[index] = items.at(index).toObject();
        const int previouslySelected = selectedItemIndex();
        m_model->setItems(parsed);
        int selection = previouslySelected;
        if (selection < 0 || selection >= parsed.size()
            || parsed[selection].value(QStringLiteral("report")).toObject().isEmpty()) {
            selection = -1;
            for (int index = 0; index < parsed.size(); ++index) {
                if (!parsed[index].value(QStringLiteral("report")).toObject().isEmpty()) {
                    selection = index;
                    break;
                }
            }
        }
        if (selection >= 0)
            selectItemIndex(selection);
        finishLookup(response.value(QStringLiteral("canceled")).toBool() || m_cancelRequested);
        return;
    }
    if (method == QStringLiteral("raw")) {
        const PendingRawRequest pending = m_pendingRawRequests.take(id);
        if (pending.token.isEmpty() || pending.token != m_token)
            return;
        const QJsonObject payload = result.toObject();
        const QString responseToken = payload.value(QStringLiteral("token")).toString();
        if (!responseToken.isEmpty() && responseToken != m_token)
            return;
        if (pending.index < 0 || pending.index >= m_model->rowCount())
            return;
        QJsonObject item = m_model->item(pending.index);
        item.insert(QStringLiteral("raw_sources"), payload.value(QStringLiteral("raw_sources")).toArray());
        item.insert(QStringLiteral("raw_omitted"), false);
        m_model->setItem(pending.index, item);
        if (selectedItemIndex() == pending.index) {
            m_result->setReportItem(m_model->item(pending.index));
            if (m_resultMode == QStringLiteral("dns.inventory"))
                m_result->showDNSTab();
        }
        return;
    }
    const QString path = method == QStringLiteral("export") ? m_pendingExports.take(id) : QString();
    if (!path.isEmpty()) {
        QSaveFile file(path);
        const QByteArray content = result.toObject().value(QStringLiteral("content")).toString().toUtf8();
        if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            showExportError(file.errorString());
        else
            statusBar()->showMessage(tr("Exported %1").arg(QFileInfo(path).fileName()), 5000);
    }
}

void BatchWindow::handleFailure(const QString &id, const QString &method, const QString &message)
{
    if (method == QStringLiteral("run") && id == m_activeRequest)
        finishLookup(m_cancelRequested, message);
    else if (method == QStringLiteral("raw")) {
        const PendingRawRequest pending = m_pendingRawRequests.take(id);
        if (!pending.token.isEmpty() && pending.token == m_token && selectedItemIndex() == pending.index)
            statusBar()->showMessage(message, 7000);
    } else if (method == QStringLiteral("export") && m_pendingExports.remove(id))
        showExportError(message);
}

void BatchWindow::showExportError(const QString &message)
{
    auto *dialog = new QMessageBox(QMessageBox::Warning, tr("Could not export"), message, QMessageBox::Ok, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setTextFormat(Qt::PlainText);
    dialog->open();
}

void BatchWindow::handleProgress(const QJsonObject &progress)
{
    if (progress.value(QStringLiteral("request_id")).toString() != m_activeRequest)
        return;
    m_progress->setValue(progress.value(QStringLiteral("completed")).toInt());
}

void BatchWindow::handleItem(const QJsonObject &notification)
{
    const QJsonObject payload = notification.contains(QStringLiteral("request_id"))
        ? notification
        : notification.value(QStringLiteral("params")).toObject();
    if (payload.value(QStringLiteral("request_id")).toString() != m_activeRequest)
        return;
    const int streamedIndex = payload.value(QStringLiteral("index")).toInt(-1);
    int itemIndex = streamedIndex;
    if (!m_activeReplaceIndexes.isEmpty()) {
        if (streamedIndex < 0 || streamedIndex >= m_activeReplaceIndexes.size())
            return;
        itemIndex = m_activeReplaceIndexes.at(streamedIndex);
    }
    if (itemIndex < 0 || itemIndex >= m_model->rowCount())
        return;
    updateRow(itemIndex, payload.value(QStringLiteral("item")).toObject());
    const int completed = payload.value(QStringLiteral("completed")).toInt(-1);
    if (completed >= 0)
        m_progress->setValue(completed);
    if (selectedItemIndex() == itemIndex)
        showSelectedResult();
}

void BatchWindow::updateRow(int index, const QJsonObject &item)
{
    m_model->setItem(index, item);
}

void BatchWindow::finishLookup(bool canceled, const QString &error)
{
    m_model->settlePending(canceled, error);
    m_activeRequest.clear();
    m_activeReplaceIndexes.clear();
    setBusy(false);
    int failures = 0;
    int partials = 0;
    const QVector<QJsonObject> items = m_model->items();
    for (const QJsonObject &item : items) {
        const QJsonObject report = item.value(QStringLiteral("report")).toObject();
        if (report.value(QStringLiteral("errors")).toArray().isEmpty())
            continue;
        if (BatchTableModel::hasPopulatedResults(report))
            ++partials;
        else
            ++failures;
    }
    m_retry->setEnabled(!m_token.isEmpty() && (failures > 0 || partials > 0));
    m_export->setEnabled(!m_token.isEmpty());
    m_table->setSortingEnabled(true);
    showSelectedResult();
    if (!error.isEmpty())
        statusBar()->showMessage(error);
    else if (canceled)
        statusBar()->showMessage(tr("Batch canceled."), 7000);
    else if (partials > 0)
        statusBar()->showMessage(tr("Batch complete: %1 failed, %2 partial.").arg(failures).arg(partials), 7000);
    else
        statusBar()->showMessage(tr("Batch complete: %1 failures.").arg(failures), 7000);
}

void BatchWindow::setBusy(bool busy)
{
    m_start->setVisible(!busy);
    m_cancel->setVisible(busy);
    m_progress->setVisible(busy);
    m_mode->setEnabled(!busy);
    m_workers->setEnabled(!busy);
    m_targets->setReadOnly(busy);
    if (busy) {
        m_retry->setEnabled(false);
        m_export->setEnabled(false);
    }
}

int BatchWindow::selectedItemIndex() const
{
    const QModelIndex current = m_table->currentIndex();
    if (!current.isValid() || !m_table->selectionModel()->isRowSelected(current.row(), current.parent()))
        return -1;
    const QModelIndex source = m_proxy->mapToSource(current);
    return source.isValid() ? source.row() : -1;
}

void BatchWindow::selectItemIndex(int index)
{
    if (index < 0 || index >= m_model->rowCount())
        return;
    const QModelIndex proxy = m_proxy->mapFromSource(m_model->index(index, 0));
    if (proxy.isValid())
        m_table->selectRow(proxy.row());
}

void BatchWindow::requestRawIfNeeded(int index)
{
    if (!m_engine || !m_engine->isReady() || m_token.isEmpty() || index < 0 || index >= m_model->rowCount())
        return;
    if (!BatchTableModel::needsRawFetch(m_model->item(index)))
        return;
    for (auto it = m_pendingRawRequests.constBegin(); it != m_pendingRawRequests.constEnd(); ++it) {
        if (it.value().token == m_token && it.value().index == index)
            return;
    }
    const QString requestId = m_engine->request(
        QStringLiteral("raw"),
        {{QStringLiteral("token"), m_token}, {QStringLiteral("index"), index}});
    m_pendingRawRequests.insert(requestId, {m_token, index});
}

void BatchWindow::showSelectedResult()
{
    const int index = selectedItemIndex();
    if (index >= 0 && index < m_model->rowCount()
        && !m_model->item(index).value(QStringLiteral("report")).toObject().isEmpty()) {
        m_result->setReportItem(m_model->item(index));
        if (m_resultMode == QStringLiteral("dns.inventory"))
            m_result->showDNSTab();
        requestRawIfNeeded(index);
    } else {
        m_result->clearResult();
    }
}
