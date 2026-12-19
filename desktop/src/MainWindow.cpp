#include "MainWindow.h"

#include "AdvancedDialog.h"
#include "BatchWindow.h"
#include "EngineClient.h"
#include "ExternalLinks.h"
#include "HelpDialog.h"
#include "ResultWidget.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include "CommandPaletteDialog.h"
#include "CompareDialog.h"
#include "SnapshotAuditDialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QStringListModel>
#include <QTabWidget>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QUrl>
#include <QVBoxLayout>

#include <utility>

struct MainWindow::Tab : QWidget {
    struct Entry {
        QString target, operation, token, rawRequest;
        QJsonObject item;
    };
    QString target, operation, request;
    QList<Entry> history;
    int position = -1;
    ResultWidget *result = new ResultWidget(this);
    QStringList types{"A", "AAAA"};
    QString customTypes, resolver;
    bool expanded = false;
    bool dnssec = false;
    bool ip = false;
    QString token() const { return position < 0 || !request.isEmpty() ? QString() : history.at(position).token; }

    Tab()
    {
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->addWidget(result);
    }
};

namespace {
bool needsRawFetch(const QJsonObject &item)
{
    return item.value(QStringLiteral("raw_omitted")).toBool()
        && item.value(QStringLiteral("raw_available")).toBool()
        && item.value(QStringLiteral("raw_sources")).toArray().isEmpty();
}
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , m_engine(new EngineClient(this))
    , m_advanced(new AdvancedDialog(this))
    , m_help(new HelpDialog(this))
    , m_target(new QLineEdit(this))
    , m_lookup(new QPushButton(tr("Lookup"), this))
    , m_scan(new QPushButton(tr("Inspect"), this))
    , m_dns(new QPushButton(tr("DNS Query"), this))
    , m_diagnose(new QPushButton(tr("Diagnose"), this))
    , m_investigate(new QPushButton(tr("Investigate"), this))
    , m_batch(new QPushButton(tr("Batch…"), this))
    , m_cancel(new QPushButton(tr("Cancel"), this))
    , m_progress(new QProgressBar(this))
    , m_tabs(new QTabWidget(this))
    , m_recent(new QStringListModel(this))
    , m_validationTimer(new QTimer(this))
{
    setWindowTitle(tr("Whodis"));
    setWindowIcon(QIcon(QStringLiteral(":/icons/whodis.png")));
    resize(900, 640);
    m_target->setObjectName("targetEdit");
    auto *completion = new QCompleter(m_recent, this);
    completion->setCaseSensitivity(Qt::CaseInsensitive);
    m_target->setCompleter(completion);
    m_target->setPlaceholderText(tr("Domain, IP, ASN, or URL"));
    m_target->setClearButtonEnabled(true);
    m_target->setAccessibleName(tr("Domain, IP, ASN, or URL"));
    m_lookup->setAccessibleName(tr("Registration lookup"));
    m_scan->setAccessibleName(tr("Registration and DNS inspection"));
    m_dns->setAccessibleName(tr("DNS query"));
    m_dns->setCheckable(true);
    m_diagnose->setAccessibleName(tr("Domain diagnosis"));
    m_investigate->setAccessibleName(tr("Technology investigation"));
    m_batch->setAccessibleName(tr("Batch lookup"));
    m_cancel->setAccessibleName(tr("Cancel current operation"));
    m_progress->setAccessibleName(tr("Operation progress"));
    m_lookup->setDefault(true);
    m_progress->setRange(0, 0);
    m_progress->setMaximumWidth(150);
    m_progress->setVisible(false);
    m_cancel->setVisible(false);
    m_validationTimer->setSingleShot(true);
    m_validationTimer->setInterval(250);

    auto *queryLayout = new QHBoxLayout;
    queryLayout->addWidget(m_target, 1);
    queryLayout->addWidget(m_lookup);
    queryLayout->addWidget(m_scan);
    queryLayout->addWidget(m_dns);
    queryLayout->addWidget(m_diagnose);
    queryLayout->addWidget(m_investigate);
    queryLayout->addWidget(m_batch);
    queryLayout->addWidget(m_cancel);
    queryLayout->addWidget(m_progress);
    auto *central = new QWidget(this);
    auto *centralLayout = new QVBoxLayout(central);
    centralLayout->addLayout(queryLayout);
    m_dnsBar = createDNSBar();
    centralLayout->addWidget(m_dnsBar);
    centralLayout->addWidget(createWarning());
    m_tabs->setObjectName("investigationTabs");
    m_tabs->setTabsClosable(true);
    centralLayout->addWidget(m_tabs, 1);
    setCentralWidget(central);

    auto *fileMenu = menuBar()->addMenu(tr("&File"));
    auto *create = fileMenu->addAction(tr("New Tab"), this, &MainWindow::newTab);
    create->setShortcut(QKeySequence("Ctrl+T"));
    auto *close = fileMenu->addAction(tr("Close Tab"), this, [this] { closeTab(m_tabs->currentIndex()); });
    close->setShortcut(QKeySequence("Ctrl+W"));
    auto *batchAction = fileMenu->addAction(tr("&Batch Lookup…"));
    batchAction->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
    connect(batchAction, &QAction::triggered, this, &MainWindow::openBatch);
    m_saveAction = fileMenu->addAction(tr("&Save Result…"));
    m_saveAction->setShortcut(QKeySequence::Save);
    connect(m_saveAction, &QAction::triggered, this, &MainWindow::saveCurrent);
    m_redact = fileMenu->addAction(tr("Save Privacy-Redacted Result…"), this, &MainWindow::saveRedacted);
    fileMenu->addSeparator();
    auto *exitAction = fileMenu->addAction(tr("E&xit"));
    exitAction->setShortcut(QKeySequence::Quit);
    connect(exitAction, &QAction::triggered, this, &QWidget::close);
    auto *editMenu = menuBar()->addMenu(tr("&Edit"));
    m_copySelectionAction = editMenu->addAction(tr("&Copy Selection"));
    m_copySelectionAction->setObjectName(QStringLiteral("copySelectionAction"));
    m_copySelectionAction->setShortcut(QKeySequence::Copy);
    connect(m_copySelectionAction, &QAction::triggered, this, &MainWindow::copySelection);
    m_copyResultAction = editMenu->addAction(tr("Copy &Full Result"));
    m_copyResultAction->setObjectName(QStringLiteral("copyFullResultAction"));
    connect(m_copyResultAction, &QAction::triggered, this, &MainWindow::copyFullResult);
    auto *toolsMenu = menuBar()->addMenu(tr("&Tools"));
    auto *palette = toolsMenu->addAction(tr("Command Palette…"), this, &MainWindow::openPalette);
    palette->setShortcut(QKeySequence("Ctrl+K"));
    m_audit = toolsMenu->addAction(tr("Snapshots, Diff and Policy Check…"), this, &MainWindow::openAudit);
    m_sideBySide = toolsMenu->addAction(tr("Compare Tabs Side by Side…"), this, &MainWindow::compareTabs);
    m_compareAction = toolsMenu->addAction(tr("Compare DNS Resolvers"), this, &MainWindow::runDNSCompare);
    m_traceAction = toolsMenu->addAction(tr("Trace DNS Delegation"), this, &MainWindow::runDNSTrace);
    toolsMenu->addSeparator();
    m_axfrAction = toolsMenu->addAction(tr("Authoritative Zone Transfer…"), this, &MainWindow::runAXFR);
    toolsMenu->addAction(tr("Advanced Lookup Options…"), this, &MainWindow::openAdvanced);
    auto *helpMenu = menuBar()->addMenu(tr("&Help"));
    auto *helpAction = helpMenu->addAction(tr("&Whodis Help"), this, &MainWindow::openHelp);
    helpAction->setShortcut(QKeySequence::HelpContents);
    helpMenu->addSeparator();
    helpMenu->addAction(tr("Whodis &Homepage"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://cyberbrand.net/whodis/")), this);
    });
    helpMenu->addAction(tr("&Online Documentation"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://github.com/masterhej/whodis#readme")), this);
    });
    helpMenu->addAction(tr("Report an &Issue…"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://github.com/masterhej/whodis/issues/new/choose")), this);
    });
    helpMenu->addSeparator();
    helpMenu->addAction(tr("About Whodis"), this, [this] {
        QMessageBox::about(this, tr("About Whodis"),
                           tr("Whodis %1\nWeb Host Observatory Domain Investigation Suite\n\nA full, evidence-backed domain investigation suite for registration, DNS, infrastructure, diagnostics, technology detection, research, and change monitoring.\n\nHomepage: https://cyberbrand.net/whodis/\nSource and releases: https://github.com/masterhej/whodis\n\nMIT © 2026 Aleksandr Oreshkin")
                               .arg(QStringLiteral(WHODIS_GUI_VERSION)));
    });

    auto *toolbar = addToolBar(tr("Actions"));
    toolbar->setMovable(false);
    toolbar->addAction(create);
    m_back = editMenu->addAction(tr("Back"), this, [this] { navigate(-1); });
    m_forward = editMenu->addAction(tr("Forward"), this, [this] { navigate(1); });
    m_back->setShortcut(QKeySequence("Alt+Left"));
    m_forward->setShortcut(QKeySequence("Alt+Right"));
    toolbar->addAction(m_back);
    toolbar->addAction(m_forward);
    toolbar->addSeparator();
    toolbar->addAction(m_saveAction);
    toolbar->addAction(m_copyResultAction);
    toolbar->addAction(m_copySelectionAction);
    toolbar->addSeparator();
    toolbar->addAction(tr("Advanced…"), this, &MainWindow::openAdvanced);

    connect(m_target, &QLineEdit::textChanged, this, &MainWindow::scheduleValidation);
    connect(m_target, &QLineEdit::selectionChanged, this, &MainWindow::updateActionState);
    connect(m_target, &QLineEdit::returnPressed, this, &MainWindow::runLookup);
    connect(m_validationTimer, &QTimer::timeout, this, &MainWindow::validateTarget);
    connect(m_lookup, &QPushButton::clicked, this, &MainWindow::runLookup);
    connect(m_scan, &QPushButton::clicked, this, &MainWindow::runDNSScan);
    connect(m_dns, &QPushButton::toggled, m_dnsBar, &QWidget::setVisible);
    connect(m_diagnose, &QPushButton::clicked, this, &MainWindow::runDiagnose);
    connect(m_investigate, &QPushButton::clicked, this, &MainWindow::runInvestigate);
    connect(m_batch, &QPushButton::clicked, this, &MainWindow::openBatch);
    connect(m_cancel, &QPushButton::clicked, this, &MainWindow::cancelLookup);
    connect(m_tabs, &QTabWidget::currentChanged, this, &MainWindow::activateTab);
    connect(m_tabs, &QTabWidget::tabCloseRequested, this, &MainWindow::closeTab);
    m_advanced->setEngineClient(m_engine);
    connect(qApp, &QApplication::focusChanged, this, [this] { updateActionState(); });
    connect(m_engine, &EngineClient::engineReady, this, [this](const QString &version, int, const QJsonArray &linkProviders) {
        m_advanced->setInvestigationLinkProviders(linkProviders);
        m_linkProviders = linkProviders;
        for (int i = 0; i < m_tabs->count(); ++i)
            tabAt(i)->result->setInvestigationLinkProviders(linkProviders);
        statusBar()->showMessage(tr("Engine %1 ready").arg(version), 3000);
        scheduleValidation();
        updateActionState();
    });
    connect(m_engine, &EngineClient::engineUnavailable, this, [this](const QString &message) {
        for (int i = 0; i < m_tabs->count(); ++i) {
            for (auto &entry : tabAt(i)->history) {
                entry.token.clear();
                entry.rawRequest.clear();
            }
        }
        statusBar()->showMessage(message);
        updateActionState();
    });
    connect(m_engine, &EngineClient::responseReceived, this, &MainWindow::handleResponse);
    connect(m_engine, &EngineClient::requestFailed, this, &MainWindow::handleFailure);
    connect(m_engine, &EngineClient::progressReceived, this, &MainWindow::handleProgress);

    QSettings settings;
    restoreGeometry(settings.value(QStringLiteral("main/geometry")).toByteArray());
    const QJsonDocument advanced = QJsonDocument::fromJson(settings.value(QStringLiteral("advanced/options")).toByteArray());
    if (advanced.isObject()) {
        QJsonObject saved = advanced.object();
        saved.remove("network_policy");
        saved.remove("enrichments");
        saved.remove("refresh_bootstrap");
        QJsonObject investigation = saved.value(QStringLiteral("investigation")).toObject();
        investigation.remove(QStringLiteral("enrichments"));
        saved.insert(QStringLiteral("investigation"), investigation);
        m_advanced->setOptions(saved);
    }
    newTab();
    m_engine->start();
    updateActionState();
}

MainWindow::~MainWindow()
{
    disconnect(qApp, nullptr, this, nullptr);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    for (int i = 0; i < m_tabs->count(); ++i) {
        if (!tabAt(i)->request.isEmpty())
            m_engine->cancel(tabAt(i)->request);
    }
    QSettings settings;
    settings.setValue(QStringLiteral("main/geometry"), saveGeometry());
    QMainWindow::closeEvent(event);
}

void MainWindow::scheduleValidation()
{
    m_parseRequest.clear();
    m_parseInput.clear();
    m_validKind.clear();
    m_target->setToolTip({});
    if (m_target->text().trimmed().isEmpty())
        m_validationTimer->stop();
    else
        m_validationTimer->start();
    updateActionState();
}

void MainWindow::validateTarget()
{
    const QString input = m_target->text().trimmed();
    if (!m_engine->isReady() || input.isEmpty())
        return;
    m_parseInput = input;
    m_parseRequest = m_engine->request(QStringLiteral("parse"), {{QStringLiteral("input"), input}});
}

void MainWindow::runLookup()
{
    if (m_lookup->isEnabled())
        startOperation(QStringLiteral("registration"));
}

void MainWindow::runDNSScan()
{
    startOperation(QStringLiteral("inspect"));
}

void MainWindow::runDNSQuery()
{
    m_dns->toggle();
}

void MainWindow::runDNSCompare()
{
    startOperation(QStringLiteral("dns.compare"));
}

void MainWindow::runDNSTrace()
{
    startOperation(QStringLiteral("dns.trace"));
}

void MainWindow::runDiagnose()
{
    startOperation(QStringLiteral("diagnose"));
}

void MainWindow::runInvestigate()
{
    startOperation(QStringLiteral("investigate"));
}

void MainWindow::runAXFR()
{
    if (m_validKind != QStringLiteral("registrable_domain"))
        return;
    if (QMessageBox::question(this, tr("Attempt zone transfer"),
                              tr("Whodis will ask the authoritative nameservers for a complete zone transfer. Most public zones correctly refuse this. Continue?")) == QMessageBox::Yes)
        startOperation(QStringLiteral("dns.transfer"));
}

void MainWindow::startOperation(const QString &operation, const QString &relatedTarget)
{
    const QString target = (relatedTarget.isEmpty() ? m_target->text() : relatedTarget).trimmed();
    if (!m_engine->isReady() || target.isEmpty() || !m_current->request.isEmpty())
        return;
    QJsonObject params = m_advanced->options();
    if (operation != QStringLiteral("investigate"))
        params.remove(QStringLiteral("investigation"));
    else if (params.value(QStringLiteral("timeout_ms")).toInt() == 15000)
        params.insert(QStringLiteral("timeout_ms"), 30000);
    const QString resolver = params.take(QStringLiteral("resolver")).toString();
    QJsonObject dns = params.value(QStringLiteral("dns")).toObject();
    if (!resolver.isEmpty())
        dns.insert(QStringLiteral("resolvers"), QJsonArray{resolver});
    if (operation == "dns.query" && !applyDNSOptions(dns))
        return;
    if (!dns.isEmpty())
        params.insert(QStringLiteral("dns"), dns);
    params.insert(QStringLiteral("targets"), QJsonArray{target});
    params.insert(QStringLiteral("operation"), operation);
    m_current->request = m_engine->request(QStringLiteral("run"), params);
    m_current->operation = operation;
    m_current->target = target;
    auto recent = m_recent->stringList();
    recent.removeAll(target);
    recent.prepend(target);
    m_recent->setStringList(recent);
    if (!relatedTarget.isEmpty())
        m_target->setText(target);
    setBusy(true);
    if (operation == QStringLiteral("investigate"))
        statusBar()->showMessage(tr("Profiling the public web stack and infrastructure…"));
    else if (operation == QStringLiteral("diagnose"))
        statusBar()->showMessage(tr("Diagnosing DNS, web, TLS, mail, and services…"));
    else if (operation.startsWith(QStringLiteral("dns.")))
        statusBar()->showMessage(tr("Running DNS operation…"));
    else
        statusBar()->showMessage(tr("Looking up registration…"));
}

void MainWindow::cancelLookup()
{
    if (!m_current->request.isEmpty())
        m_engine->cancel(m_current->request);
}

void MainWindow::openBatch()
{
    auto *window = new BatchWindow(m_engine, [this] { return m_advanced->options(); }, this);
    window->setAttribute(Qt::WA_DeleteOnClose);
    window->show();
    window->raise();
}

void MainWindow::openAdvanced()
{
    const QJsonObject previous = m_advanced->options();
    if (m_advanced->exec() != QDialog::Accepted) {
        m_advanced->setOptions(previous);
    } else {
        const auto dnssec = [](const QJsonObject &options) {
            return options["dns"].toObject()["edns"].toObject()["dnssec"].toBool();
        };
        if (dnssec(previous) != dnssec(m_advanced->options()))
            m_dnssec->setChecked(dnssec(m_advanced->options()));
        QSettings settings;
        settings.setValue(QStringLiteral("advanced/options"), QJsonDocument(m_advanced->persistentOptions()).toJson(QJsonDocument::Compact));
    }
}

void MainWindow::openHelp()
{
    m_help->show();
    m_help->raise();
    m_help->activateWindow();
}

void MainWindow::copyFullResult()
{
    const QString text = m_current->result->fullResultText();
    if (!text.isEmpty()) {
        QApplication::clipboard()->setText(text);
        statusBar()->showMessage(tr("Copied full result."), 3000);
    }
}

void MainWindow::copySelection()
{
    QString text;
    if (auto *lineEdit = qobject_cast<QLineEdit *>(QApplication::focusWidget()); lineEdit && lineEdit->hasSelectedText())
        text = lineEdit->selectedText();
    else
        text = m_current->result->selectionText();
    if (!text.isEmpty()) {
        QApplication::clipboard()->setText(text);
        statusBar()->showMessage(tr("Copied selection."), 3000);
    }
}

void MainWindow::saveCurrent()
{
    saveResult(false);
}

void MainWindow::saveRedacted()
{
    saveResult(true);
}

void MainWindow::saveResult(bool redact)
{
    if (m_current->token().isEmpty())
        return;
    const QString token = m_current->token();
    const QString raw = m_current->result->currentRawSource();
    QString filters = tr("JSON (*.json);;NDJSON (*.ndjson);;CSV (*.csv);;YAML (*.yaml);;Markdown (*.md);;Plain text (*.txt)");
    if (!redact && !raw.isEmpty())
        filters += tr(";;Raw response (*.raw.txt)");
    QString selectedFilter;
    const QPointer<MainWindow> guard(this);
    const QString path = QFileDialog::getSaveFileName(this, tr("Save Whodis result"), m_current->result->currentTarget() + QStringLiteral(".json"), filters, &selectedFilter);
    if (!guard || path.isEmpty())
        return;
    QString format = QStringLiteral("json");
    if (selectedFilter.contains(QStringLiteral("YAML"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".yaml"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".yml"), Qt::CaseInsensitive))
        format = QStringLiteral("yaml");
    else if (selectedFilter.contains(QStringLiteral("NDJSON"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".ndjson"), Qt::CaseInsensitive))
        format = QStringLiteral("ndjson");
    else if (selectedFilter.contains(QStringLiteral("CSV"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".csv"), Qt::CaseInsensitive))
        format = QStringLiteral("csv");
    else if (selectedFilter.contains(QStringLiteral("Markdown"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".md"), Qt::CaseInsensitive))
        format = QStringLiteral("markdown");
    else if (selectedFilter.contains(QStringLiteral("Plain"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive))
        format = QStringLiteral("plain");
    if (!redact && (selectedFilter.contains(QStringLiteral("Raw"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".raw.txt"), Qt::CaseInsensitive))) {
        QSaveFile file(path);
        const QByteArray content = raw.toUtf8();
        if (content.isEmpty() || !file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            showSaveError(file.errorString());
        else
            statusBar()->showMessage(tr("Saved %1").arg(QFileInfo(path).fileName()), 5000);
        return;
    }
    QJsonObject params{{"token", token}, {"format", format}};
    if (redact)
        params.insert("privacy_redact", true);
    const QString id = m_engine->request(QStringLiteral("export"), params);
    m_pendingExports.insert(id, path);
}

void MainWindow::handleResponse(const QString &id, const QString &method, const QJsonValue &result)
{
    if (method == QStringLiteral("parse") && id == m_parseRequest) {
        const QJsonObject parsed = result.toObject();
        const QString input = std::exchange(m_parseInput, {});
        m_parseRequest.clear();
        if (input != m_target->text().trimmed() || input != parsed.value(QStringLiteral("input")).toString())
            return;
        m_validKind = parsed.value(QStringLiteral("subject")).toObject().value(QStringLiteral("kind")).toString();
        if (m_current->ip != (m_validKind == "ip"))
            setDNSTypes(m_validKind == "ip");
        const QString normalized = parsed.value(QStringLiteral("normalized")).toString();
        m_target->setToolTip(normalized == input ? QString() : tr("Will look up %1").arg(normalized));
        if (m_current->request.isEmpty())
            statusBar()->clearMessage();
        updateActionState();
        return;
    }
    if (method == "run" || method == "raw") {
        for (int i = 0; i < m_tabs->count(); ++i) {
            auto *tab = tabAt(i);
            if (method == "run" && tab->request == id)
                finishRun(tab, result.toObject());
            if (method == "raw")
                finishRaw(tab, id, result.toObject());
        }
        return;
    }
    const QString path = method == QStringLiteral("export") ? m_pendingExports.take(id) : QString();
    if (!path.isEmpty()) {
        QSaveFile file(path);
        const QByteArray content = result.toObject().value(QStringLiteral("content")).toString().toUtf8();
        if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            showSaveError(file.errorString());
        else
            statusBar()->showMessage(tr("Saved %1").arg(QFileInfo(path).fileName()), 5000);
    }
}

void MainWindow::handleFailure(const QString &id, const QString &method, const QString &message)
{
    if (method == QStringLiteral("parse") && id == m_parseRequest) {
        m_parseRequest.clear();
        m_parseInput.clear();
        m_validKind.clear();
        m_target->setToolTip(message);
        if (m_current->request.isEmpty())
            statusBar()->showMessage(message);
        updateActionState();
        return;
    }
    for (int i = 0; i < m_tabs->count(); ++i) {
        auto *tab = tabAt(i);
        if (method == "run" && tab->request == id) {
            tab->request.clear();
            if (tab == m_current) {
                setBusy(false);
                statusBar()->showMessage(message);
            }
            return;
        }
        if (method == "raw") {
            for (auto &entry : tab->history) {
                if (entry.rawRequest == id) {
                    entry.rawRequest.clear();
                    if (tab == m_current && entry.token == tab->token())
                        statusBar()->showMessage(message, 7000);
                    return;
                }
            }
        }
    }
    if (method == QStringLiteral("export") && m_pendingExports.remove(id)) {
        showSaveError(message);
    }
}

void MainWindow::showSaveError(const QString &message)
{
    auto *dialog = new QMessageBox(QMessageBox::Warning, tr("Could not save"), message, QMessageBox::Ok, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setTextFormat(Qt::PlainText);
    dialog->open();
}

void MainWindow::handleProgress(const QJsonObject &progress)
{
    if (progress.value(QStringLiteral("request_id")).toString() == m_current->request)
        statusBar()->showMessage(tr("Lookup complete; preparing result…"));
}

void MainWindow::setBusy(bool busy)
{
    m_target->setReadOnly(busy);
    m_lookup->setVisible(!busy);
    m_scan->setVisible(!busy);
    m_dns->setVisible(!busy);
    m_diagnose->setVisible(!busy);
    m_investigate->setVisible(!busy);
    m_batch->setEnabled(!busy);
    m_cancel->setVisible(busy);
    m_progress->setVisible(busy);
    updateActionState();
}

void MainWindow::updateActionState()
{
    if (!m_current)
        return;
    const bool idle = m_current->request.isEmpty();
    const bool valid = !m_validKind.isEmpty();
    const bool domain = m_validKind == QStringLiteral("registrable_domain");
    const bool dnsName = domain || m_validKind == QStringLiteral("dns_name");
    m_lookup->setEnabled(m_engine->isReady() && idle && valid && m_validKind != QStringLiteral("dns_name"));
    m_scan->setEnabled(m_engine->isReady() && idle && domain);
    m_dns->setEnabled(idle);
    m_diagnose->setEnabled(m_engine->isReady() && idle && domain);
    m_investigate->setEnabled(m_engine->isReady() && idle && domain);
    m_axfrAction->setEnabled(m_engine->isReady() && idle && domain);
    m_compareAction->setEnabled(m_engine->isReady() && idle && dnsName);
    m_traceAction->setEnabled(m_engine->isReady() && idle && dnsName);
    m_runDNS->setEnabled(m_engine->isReady() && idle && (dnsName || m_validKind == QStringLiteral("ip")));
    m_dnsBar->setEnabled(idle);
    m_back->setEnabled(idle && m_current->position > 0);
    m_forward->setEnabled(idle && m_current->position + 1 < m_current->history.size());
    m_redact->setEnabled(!m_current->token().isEmpty() && m_engine->protocolVersion() >= 6);
    m_audit->setEnabled(m_engine->isReady() && m_engine->protocolVersion() >= 6);
    int reports = 0;
    for (int i = 0; i < m_tabs->count(); ++i)
        reports += tabAt(i)->position >= 0;
    m_sideBySide->setEnabled(reports >= 2);
    m_saveAction->setEnabled(!m_current->token().isEmpty());
    m_copyResultAction->setEnabled(!m_current->result->currentTarget().isEmpty());
    const auto *lineEdit = qobject_cast<QLineEdit *>(QApplication::focusWidget());
    const bool lineEditSelection = lineEdit && lineEdit->hasSelectedText();
    m_copySelectionAction->setEnabled(lineEdit ? lineEditSelection : m_current->result->hasSelection());
}

MainWindow::Tab *MainWindow::tabAt(int index) const
{
    return static_cast<Tab *>(m_tabs->widget(index));
}

void MainWindow::newTab()
{
    auto *tab = new Tab;
    tab->dnssec = m_advanced->options()["dns"].toObject()["edns"].toObject()["dnssec"].toBool();
    tab->result->setInvestigationLinkProviders(m_linkProviders);
    connect(tab->result, &ResultWidget::selectionAvailabilityChanged, this, &MainWindow::updateActionState);
    connect(tab->result, &ResultWidget::investigateRequested, this, [this, tab](const QString &target) {
        if (tab == m_current && !target.trimmed().isEmpty())
            startOperation("investigate", target);
    });
    connect(tab->result, &ResultWidget::pivotRequested, this, &MainWindow::pivot);
    m_tabs->setCurrentIndex(m_tabs->addTab(tab, tr("New investigation")));
    m_target->setFocus();
}

void MainWindow::closeTab(int index)
{
    auto *tab = tabAt(index);
    if (!tab)
        return;
    if (m_tabs->count() == 1)
        newTab();
    if (!tab->request.isEmpty())
        m_engine->cancel(tab->request);
    m_tabs->removeTab(index);
    tab->deleteLater();
    updateActionState();
}

void MainWindow::activateTab(int index)
{
    if (index < 0 || m_current == tabAt(index))
        return;
    if (m_current) {
        m_current->target = m_target->text();
        m_current->expanded = m_dns->isChecked();
        m_current->resolver = m_resolver->currentText();
        m_current->dnssec = m_dnssec->isChecked();
        m_current->customTypes = m_customTypes->text();
        m_current->types.clear();
        for (auto *chip : m_chips) {
            if (chip->isChecked())
                m_current->types.append(chip->text());
        }
    }
    m_current = tabAt(index);
    m_target->setText(m_current->target);
    m_dns->setChecked(m_current->expanded);
    m_resolver->setCurrentText(m_current->resolver.isEmpty() ? m_resolver->itemText(0) : m_current->resolver);
    m_dnssec->setChecked(m_current->dnssec);
    m_customTypes->setText(m_current->customTypes);
    for (auto *chip : m_chips)
        chip->setChecked(m_current->types.contains(chip->text()));
    statusBar()->clearMessage();
    setBusy(!m_current->request.isEmpty());
    scheduleValidation();
}

void MainWindow::navigate(int delta)
{
    const int pos = m_current->position + delta;
    if (!m_current->request.isEmpty() || pos < 0 || pos >= m_current->history.size())
        return;
    m_current->position = pos;
    const auto &entry = m_current->history.at(pos);
    m_current->operation = entry.operation;
    m_target->setText(entry.target);
    m_tabs->setTabText(m_tabs->currentIndex(), QString(entry.target).replace("&", "&&"));
    m_tabs->setTabToolTip(m_tabs->currentIndex(), entry.operation);
    m_current->result->setReportItem(entry.item);
    updateActionState();
}

void MainWindow::pivot(const QString &target, const QString &operation)
{
    newTab();
    m_target->setText(target);
    if (operation == "dns.query") {
        setDNSTypes(target.contains(':') || target.contains(QRegularExpression(R"(^\d+\.\d+\.\d+\.\d+$)")));
        m_dns->setChecked(true);
    }
    startOperation(operation);
}

void MainWindow::finishRun(Tab *tab, const QJsonObject &lookup)
{
    tab->request.clear();
    const auto items = lookup["items"].toArray();
    if (items.isEmpty()) {
        if (tab == m_current) {
            setBusy(false);
            statusBar()->showMessage(tr("The engine returned no result."));
        }
        return;
    }
    const auto item = items.first().toObject();
    const auto token = lookup["token"].toString();
    ++tab->position;
    tab->history.resize(tab->position);
    tab->history.append(Tab::Entry{tab->target, tab->operation, token, {}, item});
    if (!token.isEmpty() && m_engine->isReady() && needsRawFetch(item))
        tab->history.last().rawRequest = m_engine->request("raw", {{"token", token}, {"index", 0}});
    tab->result->setReportItem(item);
    m_tabs->setTabText(m_tabs->indexOf(tab), QString(tab->target).replace("&", "&&"));
    m_tabs->setTabToolTip(m_tabs->indexOf(tab), tab->operation);
    if (tab == m_current) {
        setBusy(false);
        const auto errors = item["report"].toObject()["errors"].toArray();
        statusBar()->showMessage(errors.isEmpty() ? tr("Operation complete.") :
                                 tr("Operation complete with %1 partial error(s).").arg(errors.size()), 5000);
    }
    updateActionState();
}

void MainWindow::finishRaw(Tab *tab, const QString &id, const QJsonObject &payload)
{
    for (int i = 0; i < tab->history.size(); ++i) {
        auto &entry = tab->history[i];
        if (entry.rawRequest != id || id.isEmpty())
            continue;
        entry.rawRequest.clear();
        if (entry.token.isEmpty() || payload["token"].toString(entry.token) != entry.token)
            return;
        entry.item["raw_sources"] = payload["raw_sources"];
        entry.item["raw_omitted"] = false;
        if (i == tab->position)
            tab->result->setRawSources(payload["raw_sources"].toArray());
        return;
    }
}

QWidget *MainWindow::createWarning()
{
    auto *bar = new QWidget(this);
    bar->setObjectName("networkPolicyBanner");
    bar->setStyleSheet("#networkPolicyBanner { background: #ffdd87; } #networkPolicyBanner QLabel { color: #382200; font-weight: bold; }");
    auto *layout = new QHBoxLayout(bar);
    auto *warning = new QLabel(tr("Warning — private network access or insecure HTTP is allowed."), bar);
    warning->setWordWrap(true);
    layout->addWidget(warning, 1);
    auto *reset = new QPushButton(tr("Reset to Public-Only"), bar);
    reset->setObjectName("resetNetworkPolicy");
    layout->addWidget(reset);
    const auto updateWarning = [this, bar] { bar->setVisible(m_advanced->hasNonDefaultNetworkPolicy()); };
    connect(m_advanced, &QDialog::accepted, bar, updateWarning);
    connect(reset, &QPushButton::clicked, this, [this, updateWarning] {
        auto options = m_advanced->options();
        options.remove("network_policy");
        m_advanced->setOptions(options);
        updateWarning();
    });
    updateWarning();
    return bar;
}

QWidget *MainWindow::createDNSBar()
{
    auto *bar = new QWidget(this);
    bar->setObjectName("dnsWorkbench");
    auto *layout = new QVBoxLayout(bar);
    layout->setContentsMargins(0, 0, 0, 0);
    auto *types = new QHBoxLayout;
    for (const QString &name : QStringLiteral("A AAAA MX TXT NS SOA CAA HTTPS DNSKEY DS TLSA PTR").split(' ')) {
        auto *chip = new QPushButton(name, bar);
        chip->setObjectName("dnsType" + name);
        chip->setCheckable(true);
        chip->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
        types->addWidget(chip, name.size() + 4);
        m_chips.append(chip);
    }
    layout->addLayout(types);
    auto *options = new QHBoxLayout;
    m_customTypes = new QLineEdit(bar);
    m_customTypes->setObjectName("dnsCustomTypes");
    m_customTypes->setPlaceholderText(tr("Other types, e.g. SRV, SVCB"));
    m_resolver = new QComboBox(bar);
    m_resolver->setObjectName("dnsResolver");
    m_resolver->setEditable(true);
    m_resolver->addItems({tr("Advanced default"), "system", "tls://dns.google", "https://cloudflare-dns.com/dns-query"});
    m_dnssec = new QCheckBox(tr("DNSSEC"), bar);
    m_dnssec->setObjectName("dnssecToggle");
    m_runDNS = new QPushButton(tr("Run"), bar);
    m_runDNS->setObjectName("runDNS");
    options->addWidget(m_customTypes, 1);
    options->addWidget(m_resolver, 1);
    options->addWidget(m_dnssec);
    options->addWidget(m_runDNS);
    layout->addLayout(options);
    connect(m_runDNS, &QPushButton::clicked, this, [this] { startOperation("dns.query"); });
    connect(m_customTypes, &QLineEdit::returnPressed, m_runDNS, &QPushButton::click);
    connect(m_customTypes, &QLineEdit::selectionChanged, this, &MainWindow::updateActionState);
    connect(m_resolver->lineEdit(), &QLineEdit::selectionChanged, this, &MainWindow::updateActionState);
    bar->hide();
    return bar;
}

void MainWindow::setDNSTypes(bool ip)
{
    m_current->ip = ip;
    for (auto *chip : m_chips)
        chip->setChecked(ip ? chip->text() == "PTR" : chip->text() == "A" || chip->text() == "AAAA");
    m_customTypes->clear();
}

bool MainWindow::applyDNSOptions(QJsonObject &dns)
{
    QStringList types;
    for (auto *chip : m_chips) {
        if (chip->isChecked())
            types.append(chip->text());
    }
    types += m_customTypes->text().toUpper().split(QRegularExpression(R"([,\s]+)"), Qt::SkipEmptyParts);
    types.removeDuplicates();
    if (types.isEmpty()) {
        statusBar()->showMessage(tr("Select or enter at least one DNS record type."));
        return false;
    }
    dns["types"] = QJsonArray::fromStringList(types);
    const auto resolver = m_resolver->currentText().trimmed();
    if (!resolver.isEmpty() && resolver != m_resolver->itemText(0))
        dns["resolvers"] = QJsonArray{resolver};
    dns["edns"] = QJsonObject{{"dnssec", m_dnssec->isChecked()}};
    return true;
}

void MainWindow::openPalette()
{
    CommandPaletteDialog palette(this);
    for (auto *button : {m_lookup, m_scan, m_dns, m_diagnose, m_investigate, m_cancel})
        palette.addCommand(button->text(), [button] { button->click(); }, button->isEnabled() && !button->isHidden());
    palette.addCommand(tr("Run DNS Query"), [this] { m_runDNS->click(); }, m_runDNS->isEnabled());
    for (auto *menu : menuBar()->actions()) {
        if (!menu->menu())
            continue;
        for (auto *action : menu->menu()->actions()) {
            if (!action->isSeparator() && action->shortcut() != QKeySequence("Ctrl+K"))
                palette.addCommand(action->text().remove('&'), [action] { action->trigger(); }, action->isEnabled());
        }
    }
    for (const auto &target : m_recent->stringList())
        palette.addCommand(tr("Recent · %1").arg(target), [this, target] {
            if (!m_current->request.isEmpty())
                newTab();
            m_target->setText(target);
            m_target->setFocus();
        });
    palette.run();
}

void MainWindow::openAudit()
{
    SnapshotAuditDialog dialog(m_engine, m_current->token(), this);
    connect(&dialog, &SnapshotAuditDialog::pivotRequested, &dialog, [this, &dialog](const QString &target, const QString &operation) {
        dialog.accept();
        pivot(target, operation);
    });
    dialog.exec();
}

void MainWindow::compareTabs()
{
    QList<QJsonObject> items;
    int selected = 0;
    for (int i = 0; i < m_tabs->count(); ++i) {
        auto *tab = tabAt(i);
        if (tab->position < 0)
            continue;
        if (tab == m_current)
            selected = items.size();
        items.append(tab->history.at(tab->position).item);
    }
    if (items.size() >= 2)
        CompareDialog(items, selected, this).exec();
}
