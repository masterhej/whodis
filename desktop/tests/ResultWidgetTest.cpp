#include "AdvancedDialog.h"
#include "HelpDialog.h"
#include "BatchTableModel.h"
#include "BatchWindow.h"
#include "EngineClient.h"
#include "ExternalLinks.h"
#include "MainWindow.h"
#include "CommandPaletteDialog.h"
#include "CompareDialog.h"
#include "SnapshotAuditDialog.h"
#include <QCompleter>
#include <QListWidget>
#include "ResultWidget.h"

#include <QAction>
#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QItemSelection>
#include <QItemSelectionModel>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QHeaderView>
#include <QPushButton>
#include <QPointer>
#include <QProcessEnvironment>
#include <QScopeGuard>
#include <QSettings>
#include <QStatusBar>
#include <QTableView>
#include <QTableWidget>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>
#include <QtTest>

#include <iostream>

namespace {
class TestEngine
{
public:
    explicit TestEngine(const QByteArray &mode = "echo")
        : m_previousEngine(qgetenv("WHODIS_GUI_ENGINE"))
    {
        const QString path = QDir::current().relativeFilePath(QCoreApplication::applicationFilePath());
        qputenv("WHODIS_GUI_ENGINE", QFile::encodeName(path));
        qputenv("WHODIS_TEST_ENGINE_MODE", mode);
    }

    ~TestEngine()
    {
        if (m_previousEngine.isNull())
            qunsetenv("WHODIS_GUI_ENGINE");
        else
            qputenv("WHODIS_GUI_ENGINE", m_previousEngine);
        qunsetenv("WHODIS_TEST_ENGINE_MODE");
    }

private:
    QByteArray m_previousEngine;
};

int runTestEngine(const QByteArray &mode)
{
    std::string line;
    while (std::getline(std::cin, line)) {
        const QJsonObject request = QJsonDocument::fromJson(QByteArray::fromStdString(line)).object();
        const QJsonValue method = request.value(QStringLiteral("method"));
        QJsonObject reply{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}};
        if (method == QStringLiteral("hello")) {
            if (mode == "silent")
                continue;
            const int requested = request.value(QStringLiteral("params")).toObject()
                .value(QStringLiteral("protocol_version")).toInt(5);
            reply.insert(QStringLiteral("id"), request.value(QStringLiteral("id")));
            reply.insert(QStringLiteral("result"), QJsonObject{
                {QStringLiteral("protocol_version"), mode == "v5" ? 5 : qMin(6, requested)},
                {QStringLiteral("engine_version"), QStringLiteral("test")},
            });
        } else if (mode == "workbench" && method == "data.status") {
            reply.insert("id", request.value("id"));
            reply.insert("result", QJsonObject{{"providers", QJsonArray{}}});
        } else if (method == QStringLiteral("invalid")) {
            if (mode == "oversized") {
                const QByteArray chunk(64 * 1024, 'x');
                for (int i = 0; i <= 1024; ++i)
                    std::cout.write(chunk.constData(), chunk.size());
                std::cout.flush();
            } else {
                std::cout << "{invalid json}\n" << std::flush;
            }
            continue;
        } else if (method == QStringLiteral("crash")) {
            return 1;
        } else if (method == QStringLiteral("run") && mode == "stream") {
            const QJsonArray targets = request.value(QStringLiteral("params")).toObject()
                .value(QStringLiteral("targets")).toArray();
            QJsonArray items;
            for (int index = 0; index < targets.size(); ++index) {
                const QString input = targets.at(index).toString();
                const QJsonObject item{{QStringLiteral("input"), input},
                                       {QStringLiteral("report"), QJsonObject{{QStringLiteral("target"), input}}}};
                items.append(item);
                const QJsonObject notification{
                    {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                    {QStringLiteral("method"), QStringLiteral("item")},
                    {QStringLiteral("params"), QJsonObject{
                        {QStringLiteral("request_id"), request.value(QStringLiteral("id"))},
                        {QStringLiteral("index"), index},
                        {QStringLiteral("completed"), index + 1},
                        {QStringLiteral("total"), targets.size()},
                        {QStringLiteral("item"), item},
                    }},
                };
                std::cout << QJsonDocument(notification).toJson(QJsonDocument::Compact).constData() << '\n' << std::flush;
            }
            reply.insert(QStringLiteral("id"), request.value(QStringLiteral("id")));
            reply.insert(QStringLiteral("result"), QJsonObject{
                {QStringLiteral("token"), QStringLiteral("stream-token")},
                {QStringLiteral("items"), items},
            });
        } else {
            reply.insert(QStringLiteral("method"), QStringLiteral("progress"));
            reply.insert(QStringLiteral("params"), request);
        }
        std::cout << QJsonDocument(reply).toJson(QJsonDocument::Compact).constData() << '\n' << std::flush;
    }
    return 0;
}

QString requestId(const QSignalSpy &requests, qsizetype index)
{
    return requests.at(index).at(0).toJsonObject().value(QStringLiteral("id")).toString();
}

QJsonObject requestParams(const QSignalSpy &requests, qsizetype index)
{
    return requests.at(index).at(0).toJsonObject().value(QStringLiteral("params")).toObject();
}

QJsonObject parsedTarget(const QString &input, const QString &kind)
{
    return {{QStringLiteral("input"), input}, {QStringLiteral("normalized"), input},
            {QStringLiteral("subject"), QJsonObject{{QStringLiteral("kind"), kind}}}};
}

QJsonObject batchItem(const QString &input, const QString &error = {})
{
    QJsonObject report{{QStringLiteral("target"), input}};
    if (!error.isEmpty())
        report.insert(QStringLiteral("errors"), QJsonArray{QJsonObject{{QStringLiteral("message"), error}}});
    return {{QStringLiteral("input"), input}, {QStringLiteral("report"), report}};
}

QVariant batchCell(const QTableView *table, int row, int column)
{
    return table->model()->index(row, column).data();
}

int batchRowForTarget(const QTableView *table, const QString &target)
{
    for (int row = 0; row < table->model()->rowCount(); ++row) {
        if (batchCell(table, row, BatchTableModel::TargetColumn).toString() == target)
            return row;
    }
    return -1;
}

void finishRun(EngineClient *engine, const QString &id, const QJsonArray &items, const QString &token)
{
    emit engine->responseReceived(id, QStringLiteral("run"),
                                  QJsonObject{{QStringLiteral("token"), token}, {QStringLiteral("items"), items}});
}

void selectExportPath(QWidget *window, const char *slot, const QString &path)
{
    const bool disabled = QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    const auto restore = qScopeGuard([disabled] {
        QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, disabled);
    });
    QTimer::singleShot(0, window, [window, path] {
        auto *dialog = window->findChild<QFileDialog *>();
        QVERIFY(dialog);
        dialog->selectFile(path);
        QVERIFY(QMetaObject::invokeMethod(dialog, "accept", Qt::DirectConnection));
    });
    QVERIFY(QMetaObject::invokeMethod(window, slot, Qt::DirectConnection));
}

void completeExportsOutOfOrder(QWidget *window, const char *slot, EngineClient *engine)
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString firstPath = dir.filePath(QStringLiteral("first.json"));
    const QString secondPath = dir.filePath(QStringLiteral("second.json"));
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    selectExportPath(window, slot, firstPath);
    selectExportPath(window, slot, secondPath);
    QTRY_COMPARE(requests.size(), 2);
    if (QByteArray(slot) == "saveCurrent")
        QVERIFY(!requestParams(requests, 0).contains("privacy_redact"));

    emit engine->responseReceived(requestId(requests, 1), QStringLiteral("export"),
                                  QJsonObject{{QStringLiteral("content"), QStringLiteral("second")}});
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("export"),
                                  QJsonObject{{QStringLiteral("content"), QStringLiteral("first")}});
    QFile first(firstPath);
    QFile second(secondPath);
    QVERIFY(first.open(QIODevice::ReadOnly));
    QVERIFY(second.open(QIODevice::ReadOnly));
    QCOMPARE(first.readAll(), QByteArray("first"));
    QCOMPARE(second.readAll(), QByteArray("second"));
}
}

class ResultWidgetTest final : public QObject
{
    Q_OBJECT

private slots:
    void displaysTargetAndDNS();
    void exposesNativeCopyActions();
    void displaysSchemaV5WorkbenchTabs();
    void displaysInvestigationStackAndRelatedTabs();
    void serializesResearchLinkSelection();
    void wrapsAndRemembersAdjustableColumns();
    void deduplicatesEquivalentTimelineAndDNSRows();
    void showsResolverAgreementAndRawSource();
    void loadsAndSearchesOfflineHelp();
    void closingBatchLeavesMainWindowAlive();
    void stripsAppImagePathsFromExternalLinkEnvironment();
    void linkFailureClosesWithItsParent();
    void mainWindowRejectsStaleValidationAndBusyRelatedLookup();
    void batchUsesCurrentOptionsAndRefreshesSelectedReport();
    void batchFailureSettlesQueuedRows();
    void engineRejectsInvalidFrames_data();
    void engineRejectsInvalidFrames();
    void engineHandshakeTimesOut();
    void engineRestartsUpToLimitWithinWindow();
    void engineNegotiatesProtocolsAndStreamsItems();
    void engineConvenienceRequestsEncodeMethods();
    void advancedDialogControlsCloudEnrichmentAndNetworkPolicyOptIns();
    void advancedDialogUsesEngineForCloudDatasetStatusAndRefresh();
    void batchStreamsItemsFiltersSortsRetriesAndRedactsExports();
    void batchModelAndProxyScaleToOneThousandRows();
    void batchCountsAllDNSSectionsDistinguishesPartialAndTracksSortedRows();
    void batchDoesNotMarkEmptyShellsAsPartial();
    void batchAndMainWindowFetchOmittedRawOnDemand();
    void compareRequiresTwoUsableResponses();
    void mainWindowDefaultsDNSQueryBySubjectKind();
    void tabsRememberReportsAndTokens();
    void backgroundTabReceivesRaw();
    void networkPolicyResetsAndIgnoresSavedOptIns();
    void paletteFiltersAndRuns();
    void schemaSixAndFindingEvidence();
    void dnsMetadataAndDelegation();
    void pivotsFromRecords_data();
    void pivotsFromRecords();
    void pivotsFromReportCells_data();
    void pivotsFromReportCells();
    void groupedPivotsAreBounded();
    void snapshotAuditRequestsAndRenders();
    void compareHighlightsDifferences();
};

void ResultWidgetTest::exposesNativeCopyActions()
{
    MainWindow window;
    window.show();
    QAction *copySelection = window.findChild<QAction *>(QStringLiteral("copySelectionAction"));
    QAction *copyFullResult = window.findChild<QAction *>(QStringLiteral("copyFullResultAction"));
    QVERIFY(copySelection);
    QVERIFY(copyFullResult);
    QCOMPARE(copySelection->text(), QStringLiteral("&Copy Selection"));
    QCOMPARE(copySelection->shortcut(), QKeySequence(QKeySequence::Copy));
    QCOMPARE(copyFullResult->text(), QStringLiteral("Copy &Full Result"));
    QVERIFY(copyFullResult->shortcut().isEmpty());

    ResultWidget *result = window.findChild<ResultWidget *>();
    QVERIFY(result);
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("A")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")}};
    result->setItem({{QStringLiteral("input"), QStringLiteral("example.com")},
                     {QStringLiteral("result"), QJsonObject{
                          {QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                          {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{record}}}},
                      }}});
    result->showDNSTab();
    QTableWidget *dns = result->findChild<QTableWidget *>(QStringLiteral("dnsTable"));
    QVERIFY(dns);
    dns->selectionModel()->select(dns->model()->index(0, 3), QItemSelectionModel::ClearAndSelect);
    dns->setFocus();
    QCoreApplication::processEvents();
    QVERIFY(copySelection->isEnabled());
    QVERIFY(copyFullResult->isEnabled());
    copySelection->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("192.0.2.1"));

    bool contextCopyFound = false;
    QTimer::singleShot(0, this, [&contextCopyFound] {
        if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
            for (QAction *action : menu->actions()) {
                if (action->text() == QStringLiteral("Copy")) {
                    contextCopyFound = true;
                    QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                                      menu->actionGeometry(action).center());
                    break;
                }
            }
        }
    });
    QApplication::clipboard()->clear();
    emit dns->customContextMenuRequested(dns->visualRect(dns->model()->index(0, 3)).center());
    QTRY_VERIFY(contextCopyFound);
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("192.0.2.1"));
}

void ResultWidgetTest::stripsAppImagePathsFromExternalLinkEnvironment()
{
    QProcessEnvironment environment;
    environment.insert(QStringLiteral("APPDIR"), QStringLiteral("/tmp/Whodis.AppDir"));
    environment.insert(QStringLiteral("APPIMAGE"), QStringLiteral("/tmp/Whodis.AppImage"));
    environment.insert(QStringLiteral("ARGV0"), QStringLiteral("whodis-gui"));
    environment.insert(QStringLiteral("PATH"), QStringLiteral("/tmp/Whodis.AppDir/usr/bin:/opt/tools:/usr/bin"));
    environment.insert(QStringLiteral("LD_LIBRARY_PATH"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/lib:/opt/vendor/lib"));
    environment.insert(QStringLiteral("QT_PLUGIN_PATH"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/plugins"));
    environment.insert(QStringLiteral("XDG_DATA_DIRS"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/share:/usr/share"));
    environment.insert(QStringLiteral("GDK_PIXBUF_MODULE_FILE"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/lib/gdk-pixbuf/loaders.cache"));

    const QProcessEnvironment sanitized = ExternalLinks::sanitizedHostEnvironment(
        environment, QStringLiteral("/tmp/Whodis.AppDir"));
    QVERIFY(!sanitized.contains(QStringLiteral("APPDIR")));
    QVERIFY(!sanitized.contains(QStringLiteral("APPIMAGE")));
    QVERIFY(!sanitized.contains(QStringLiteral("ARGV0")));
    QCOMPARE(sanitized.value(QStringLiteral("PATH")), QStringLiteral("/opt/tools:/usr/bin"));
    QCOMPARE(sanitized.value(QStringLiteral("LD_LIBRARY_PATH")), QStringLiteral("/opt/vendor/lib"));
    QVERIFY(!sanitized.contains(QStringLiteral("QT_PLUGIN_PATH")));
    QCOMPARE(sanitized.value(QStringLiteral("XDG_DATA_DIRS")), QStringLiteral("/usr/share"));
    QVERIFY(!sanitized.contains(QStringLiteral("GDK_PIXBUF_MODULE_FILE")));
}

void ResultWidgetTest::loadsAndSearchesOfflineHelp()
{
    QSettings settings;
    settings.remove(QStringLiteral("help/topic"));
    HelpDialog dialog;
    QCOMPARE(dialog.topicCount(), 9);
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Getting started"));
    dialog.setSearchText(QStringLiteral("telemetry"));
    QCoreApplication::processEvents();
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Privacy and network safety"));
    const QTextBrowser *content = dialog.findChild<QTextBrowser *>(QStringLiteral("helpContent"));
    QVERIFY(content);
    QVERIFY(content->toPlainText().contains(QStringLiteral("no account system"), Qt::CaseInsensitive));
    dialog.setSearchText(QStringLiteral("no matching help topic 12345"));
    QVERIFY(content->toPlainText().contains(QStringLiteral("No help topics match")));
    dialog.setSearchText({});
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Privacy and network safety"));
    QVERIFY(content->toPlainText().contains(QStringLiteral("no account system"), Qt::CaseInsensitive));
}

void ResultWidgetTest::closingBatchLeavesMainWindowAlive()
{
    MainWindow window;
    window.show();
    QVERIFY(QMetaObject::invokeMethod(&window, "openBatch", Qt::DirectConnection));
    QCoreApplication::processEvents();
    QPointer<BatchWindow> batch = window.findChild<BatchWindow *>();
    QVERIFY(batch);
    batch->close();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
    QVERIFY(batch.isNull());
    QVERIFY(window.isVisible());
}

void ResultWidgetTest::linkFailureClosesWithItsParent()
{
    auto *parent = new QWidget;
    QVERIFY(!ExternalLinks::open(QUrl(QStringLiteral("http://example.com")), parent));
    QPointer<QMessageBox> warning = parent->findChild<QMessageBox *>();
    QVERIFY(warning);
    QCOMPARE(warning->textFormat(), Qt::PlainText);
    delete parent;
    QVERIFY(warning.isNull());
}

void ResultWidgetTest::mainWindowRejectsStaleValidationAndBusyRelatedLookup()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    window.show();
    auto *engine = window.findChild<EngineClient *>();
    auto *target = window.centralWidget()->findChild<QLineEdit *>();
    auto *result = window.findChild<ResultWidget *>();
    QVERIFY(engine && target && result);
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QTRY_VERIFY(engine->isReady());

    const QString first = QStringLiteral("first.example");
    const QString dnsName = QStringLiteral("_service.example.com");
    const QString domain = QStringLiteral("example.com");
    const QString registrable = QStringLiteral("registrable_domain");
    target->setText(first);
    QTRY_COMPARE(requests.size(), 1);
    target->clear();
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("parse"), parsedTarget(first, registrable));
    QVERIFY(target->toolTip().isEmpty());
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(dnsName);
    QTRY_COMPARE(requests.size(), 2);
    emit engine->responseReceived(requestId(requests, 1), QStringLiteral("parse"),
                                  parsedTarget(dnsName, QStringLiteral("dns_name")));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(domain);
    QTRY_COMPARE(requests.size(), 3);
    emit engine->responseReceived(requestId(requests, 2), QStringLiteral("parse"), parsedTarget(first, registrable));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(first);
    QTRY_COMPARE(requests.size(), 4);
    emit engine->responseReceived(requestId(requests, 3), QStringLiteral("parse"), parsedTarget(first, registrable));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(target->isReadOnly());
    emit result->investigateRequested(domain);
    QCOMPARE(target->text(), first);
    QTRY_COMPARE(requests.size(), 5);
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("operation")).toString(), QStringLiteral("registration"));

    finishRun(engine, requestId(requests, 4), QJsonArray{batchItem(first)}, QStringLiteral("result-1"));
    completeExportsOutOfOrder(&window, "saveCurrent", engine);
}

void ResultWidgetTest::batchUsesCurrentOptionsAndRefreshesSelectedReport()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    auto *engine = window.findChild<EngineClient *>();
    auto *advanced = window.findChild<AdvancedDialog *>();
    QVERIFY(engine && advanced);
    QTRY_VERIFY(engine->isReady());
    advanced->setOptions({});
    QVERIFY(QMetaObject::invokeMethod(&window, "openBatch", Qt::DirectConnection));
    auto *batch = window.findChild<BatchWindow *>();
    QVERIFY(batch);
    auto *targets = batch->findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *mode = batch->findChild<QComboBox *>();
    auto *table = batch->findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    auto *result = batch->findChild<ResultWidget *>();
    QVERIFY(targets && mode && table && result);
    mode->setCurrentIndex(mode->findData(QStringLiteral("investigate")));
    const QString failed = QStringLiteral("first.example");
    const QString empty = QStringLiteral("no-report.example");
    targets->setPlainText(failed + QLatin1Char('\n') + empty);
    advanced->setOptions({{QStringLiteral("dns"), QJsonObject{{QStringLiteral("globalping"), true}}},
                          {QStringLiteral("investigation"), QJsonObject{
                               {QStringLiteral("enrichments"), QJsonArray{QStringLiteral("otx")}}}}});

    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);
    const QJsonObject initial = requestParams(requests, 0);
    QVERIFY(initial.value(QStringLiteral("dns")).toObject().value(QStringLiteral("globalping")).toBool());
    QCOMPARE(initial.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("enrichments")).toArray(),
             QJsonArray{QStringLiteral("otx")});
    table->selectRow(0);
    const QJsonObject withoutReport{{QStringLiteral("input"), empty}};
    finishRun(engine, requestId(requests, 0), {batchItem(failed, QStringLiteral("Try again")), withoutReport},
              QStringLiteral("result-1"));
    QCOMPARE(result->currentTarget(), failed);
    QVERIFY(result->fullResultText().contains(QStringLiteral("Try again")));

    advanced->setOptions({});
    QVERIFY(QMetaObject::invokeMethod(batch, "retryFailed", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    const QJsonObject retry = requestParams(requests, 1);
    QCOMPARE(retry.value(QStringLiteral("base_token")).toString(), QStringLiteral("result-1"));
    QVERIFY(!retry.value(QStringLiteral("dns")).toObject().value(QStringLiteral("globalping")).toBool());
    QVERIFY(retry.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("enrichments")).toArray().isEmpty());
    finishRun(engine, requestId(requests, 1), {batchItem(failed), withoutReport}, QStringLiteral("result-2"));
    QCOMPARE(result->currentTarget(), failed);
    QVERIFY(!result->fullResultText().contains(QStringLiteral("Try again")));
    const int emptyRow = batchRowForTarget(table, empty);
    QVERIFY(emptyRow >= 0);
    table->selectRow(emptyRow);
    QVERIFY(result->currentTarget().isEmpty());
    completeExportsOutOfOrder(batch, "exportResults", engine);
}

void ResultWidgetTest::batchFailureSettlesQueuedRows()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    BatchWindow batch(&engine);
    auto *targets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    QPushButton *retry = nullptr;
    for (auto *button : batch.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Retry Failed"))
            retry = button;
    }
    QVERIFY(targets && table && retry);
    targets->setPlainText(QStringLiteral("first.example\nsecond.example"));
    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);
    const QString message = QStringLiteral("Batch fixture failed");
    emit engine.requestFailed(requestId(requests, 0), QStringLiteral("run"), message);
    QCOMPARE(batch.statusBar()->currentMessage(), message);
    for (int row = 0; row < table->model()->rowCount(); ++row) {
        QCOMPARE(batchCell(table, row, BatchTableModel::StateColumn).toString(), QStringLiteral("Failed"));
        QCOMPARE(batchCell(table, row, BatchTableModel::ErrorColumn).toString(), message);
    }
    QVERIFY(!retry->isEnabled());

    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    finishRun(&engine, requestId(requests, 1), {batchItem(QStringLiteral("first.example"), message)}, {});
    QVERIFY(!retry->isEnabled());
}

void ResultWidgetTest::engineRejectsInvalidFrames_data()
{
    QTest::addColumn<QByteArray>("mode");
    QTest::newRow("malformed JSON") << QByteArray("malformed");
    QTest::newRow("oversized unterminated frame") << QByteArray("oversized");
}

void ResultWidgetTest::engineRejectsInvalidFrames()
{
    QFETCH(QByteArray, mode);
    const TestEngine fixture(mode);
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    QSignalSpy failures(&engine, &EngineClient::requestFailed);
    QSignalSpy unavailable(&engine, &EngineClient::engineUnavailable);
    const QString first = engine.request(QStringLiteral("parse"));
    const QString second = engine.request(QStringLiteral("invalid"));
    QTRY_COMPARE(failures.size(), 2);
    QCOMPARE(unavailable.size(), 1);
    QVERIFY(!engine.isReady());
    QStringList ids;
    for (const auto &failure : failures)
        ids.append(failure.first().toString());
    QVERIFY(ids.contains(first) && ids.contains(second));
}

void ResultWidgetTest::engineHandshakeTimesOut()
{
    const TestEngine fixture("silent");
    EngineClient engine;
    QSignalSpy failures(&engine, &EngineClient::requestFailed);
    QSignalSpy unavailable(&engine, &EngineClient::engineUnavailable);
    engine.start();
    QTRY_COMPARE_WITH_TIMEOUT(unavailable.size(), 1, 20000);
    QCOMPARE(failures.size(), 1);
    QCOMPARE(failures.first().at(1).toString(), QStringLiteral("hello"));
    QVERIFY(!engine.isReady());
}

void ResultWidgetTest::engineRestartsUpToLimitWithinWindow()
{
    const TestEngine fixture;
    EngineClient engine;
    QSignalSpy ready(&engine, &EngineClient::engineReady);
    QSignalSpy unavailable(&engine, &EngineClient::engineUnavailable);
    engine.start();
    QTRY_COMPARE(ready.size(), 1);
    QVERIFY(engine.isReady());

    for (int restart = 1; restart <= 3; ++restart) {
        engine.request(QStringLiteral("crash"));
        QTRY_COMPARE(unavailable.size(), restart);
        QTRY_COMPARE(ready.size(), restart + 1);
        QVERIFY(engine.isReady());
    }

    engine.request(QStringLiteral("crash"));
    QTRY_COMPARE(unavailable.size(), 4);
    QTest::qWait(250);
    QCOMPARE(ready.size(), 4);
    QVERIFY(!engine.isReady());
}

void ResultWidgetTest::engineNegotiatesProtocolsAndStreamsItems()
{
    {
        const TestEngine fixture("stream");
        EngineClient engine;
        QSignalSpy items(&engine, &EngineClient::itemReceived);
        engine.start();
        QTRY_VERIFY(engine.isReady());
        QCOMPARE(engine.protocolVersion(), 6);
        QSignalSpy responses(&engine, &EngineClient::responseReceived);

        const QString id = engine.request(QStringLiteral("run"), {
            {QStringLiteral("targets"), QJsonArray{QStringLiteral("one.example"), QStringLiteral("two.example")}},
            {QStringLiteral("operation"), QStringLiteral("registration")},
        });
        QTRY_COMPARE(items.size(), 2);
        const QJsonObject first = items.at(0).at(0).toJsonObject();
        QCOMPARE(first.value(QStringLiteral("request_id")).toString(), id);
        QCOMPARE(first.value(QStringLiteral("index")).toInt(), 0);
        QCOMPARE(first.value(QStringLiteral("item")).toObject().value(QStringLiteral("input")).toString(),
                 QStringLiteral("one.example"));
        QCOMPARE(items.at(1).at(0).toJsonObject().value(QStringLiteral("index")).toInt(), 1);
        QTRY_COMPARE(responses.size(), 1);
        QCOMPARE(responses.first().at(1).toString(), QStringLiteral("run"));
    }
    {
        const TestEngine fixture("v5");
        EngineClient engine;
        engine.start();
        QTRY_VERIFY(engine.isReady());
        QCOMPARE(engine.protocolVersion(), 5);
    }
}

void ResultWidgetTest::engineConvenienceRequestsEncodeMethods()
{
    const TestEngine fixture("v5");
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    QSignalSpy requests(&engine, &EngineClient::progressReceived);

    engine.requestDataStatus();
    engine.requestDataRefresh({QStringLiteral("aws"), QStringLiteral("gcp")},
                              {{QStringLiteral("allow_private"), true}});
    engine.requestDataImport(QStringLiteral("/tmp/ranges.json"), QStringLiteral("aws"));
    engine.requestSnapshotList();
    engine.requestSnapshotSave(QStringLiteral("token-1"), QStringLiteral("baseline"));
    engine.requestSnapshotShow(QStringLiteral("snapshot-1"));
    engine.requestSnapshotRemove(QStringLiteral("snapshot-1"));
    engine.requestDiff({{QStringLiteral("before"), QStringLiteral("a")}, {QStringLiteral("after"), QStringLiteral("b")}});
    engine.requestCheck({{QStringLiteral("token"), QStringLiteral("token-1")}});
    QTRY_COMPARE(requests.size(), 9);

    const QStringList expected{
        QStringLiteral("data.status"), QStringLiteral("data.refresh"), QStringLiteral("data.import"),
        QStringLiteral("snapshot.list"), QStringLiteral("snapshot.save"), QStringLiteral("snapshot.show"),
        QStringLiteral("snapshot.remove"), QStringLiteral("diff.run"), QStringLiteral("check.run"),
    };
    for (int index = 0; index < expected.size(); ++index)
        QCOMPARE(requests.at(index).at(0).toJsonObject().value(QStringLiteral("method")).toString(), expected.at(index));
    const QJsonObject refresh = requestParams(requests, 1);
    QCOMPARE(refresh.value(QStringLiteral("providers")).toArray(),
             QJsonArray({QStringLiteral("aws"), QStringLiteral("gcp")}));
    QVERIFY(refresh.value(QStringLiteral("network_policy")).toObject().value(QStringLiteral("allow_private")).toBool());
    QCOMPARE(requestParams(requests, 2).value(QStringLiteral("path")).toString(), QStringLiteral("/tmp/ranges.json"));
    QCOMPARE(requestParams(requests, 2).value(QStringLiteral("provider")).toString(), QStringLiteral("aws"));
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("token")).toString(), QStringLiteral("token-1"));
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("label")).toString(), QStringLiteral("baseline"));
    QCOMPARE(requestParams(requests, 5).value(QStringLiteral("reference")).toString(), QStringLiteral("snapshot-1"));
    QCOMPARE(requestParams(requests, 7).value(QStringLiteral("before")).toString(), QStringLiteral("a"));
    QCOMPARE(requestParams(requests, 8).value(QStringLiteral("token")).toString(), QStringLiteral("token-1"));
}

void ResultWidgetTest::advancedDialogControlsCloudEnrichmentAndNetworkPolicyOptIns()
{
    AdvancedDialog dialog;
    auto *cloud = dialog.findChild<QCheckBox *>(QStringLiteral("cloudRangesCheck"));
    auto *refreshCloud = dialog.findChild<QPushButton *>(QStringLiteral("refreshCloudRangesButton"));
    auto *importCloud = dialog.findChild<QPushButton *>(QStringLiteral("importCloudRangesButton"));
    auto *status = dialog.findChild<QLabel *>(QStringLiteral("cloudRangeStatusLabel"));
    auto *otx = dialog.findChild<QCheckBox *>(QStringLiteral("otxEnrichmentCheck"));
    auto *rpki = dialog.findChild<QCheckBox *>(QStringLiteral("rpkiEnrichmentCheck"));
    auto *ct = dialog.findChild<QCheckBox *>(QStringLiteral("ctEnrichmentCheck"));
    auto *allowPrivate = dialog.findChild<QCheckBox *>(QStringLiteral("allowPrivateNetworkCheck"));
    auto *allowInsecure = dialog.findChild<QCheckBox *>(QStringLiteral("allowInsecureHTTPCheck"));
    QVERIFY(cloud && refreshCloud && importCloud && status && otx && rpki && ct && allowPrivate && allowInsecure);
    QVERIFY(!cloud->isChecked());
    QVERIFY(!otx->isChecked() && !rpki->isChecked() && !ct->isChecked());
    QVERIFY(!allowPrivate->isChecked() && !allowInsecure->isChecked());
    QVERIFY(!dialog.hasNonDefaultNetworkPolicy());
    QVERIFY(!dialog.options().value(QStringLiteral("investigation")).toObject().contains(QStringLiteral("cloud_ranges")));
    QVERIFY(!dialog.options().contains(QStringLiteral("network_policy")));

    cloud->setChecked(true);
    rpki->setChecked(true);
    ct->setChecked(true);
    allowPrivate->setChecked(true);
    QJsonObject options = dialog.options();
    const QJsonObject investigation = options.value(QStringLiteral("investigation")).toObject();
    QVERIFY(investigation.value(QStringLiteral("cloud_ranges")).toBool());
    QCOMPARE(investigation.value(QStringLiteral("enrichments")).toArray(),
             QJsonArray({QStringLiteral("rpki"), QStringLiteral("ct")}));
    const QJsonObject policy = options.value(QStringLiteral("network_policy")).toObject();
    QVERIFY(policy.value(QStringLiteral("allow_private")).toBool());
    QVERIFY(!policy.value(QStringLiteral("allow_insecure_http")).toBool());
    QVERIFY(dialog.hasNonDefaultNetworkPolicy());

    QJsonObject refreshOptions = dialog.options();
    refreshOptions.insert(QStringLiteral("refresh_bootstrap"), true);
    dialog.setOptions(refreshOptions);
    const QJsonObject persistent = dialog.persistentOptions();
    QVERIFY(persistent.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("cloud_ranges")).toBool());
    QVERIFY(!persistent.value(QStringLiteral("investigation")).toObject().contains(QStringLiteral("enrichments")));
    QVERIFY(!persistent.contains(QStringLiteral("network_policy")));
    QVERIFY(!persistent.contains(QStringLiteral("refresh_bootstrap")));

    dialog.setOptions({
        {QStringLiteral("investigation"), QJsonObject{
            {QStringLiteral("cloud_ranges"), true},
            {QStringLiteral("enrichments"), QJsonArray{QStringLiteral("otx"), QStringLiteral("rpki"), QStringLiteral("ct")}},
        }},
        {QStringLiteral("network_policy"), QJsonObject{
            {QStringLiteral("allow_private"), true}, {QStringLiteral("allow_insecure_http"), true},
        }},
    });
    QCOMPARE(dialog.options().value(QStringLiteral("investigation")).toObject()
                 .value(QStringLiteral("enrichments")).toArray(),
             QJsonArray({QStringLiteral("otx"), QStringLiteral("rpki"), QStringLiteral("ct")}));
    QVERIFY(dialog.options().value(QStringLiteral("network_policy")).toObject()
                .value(QStringLiteral("allow_insecure_http")).toBool());

    dialog.setCloudRangeStatus(QJsonArray{QJsonObject{
        {QStringLiteral("provider"), QStringLiteral("aws")},
        {QStringLiteral("count"), 42},
    }}, QStringLiteral("refresh warning"));
    QVERIFY(status->text().contains(QStringLiteral("aws")));
    QVERIFY(status->text().contains(QStringLiteral("42")));
    QVERIFY(status->text().contains(QStringLiteral("refresh warning")));

    QSignalSpy refreshSignals(&dialog, &AdvancedDialog::refreshCloudRangesRequested);
    refreshCloud->click();
    QCOMPARE(refreshSignals.size(), 1);

    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString importPath = dir.filePath(QStringLiteral("ranges.json"));
    QFile importFile(importPath);
    QVERIFY(importFile.open(QIODevice::WriteOnly));
    importFile.write("{}");
    importFile.close();
    QSignalSpy importSignals(&dialog, &AdvancedDialog::importCloudRangesRequested);
    const bool nativeDialogsDisabled = QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    const auto restoreDialogs = qScopeGuard([nativeDialogsDisabled] {
        QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, nativeDialogsDisabled);
    });
    QTimer::singleShot(0, &dialog, [&dialog, importPath] {
        auto *fileDialog = dialog.findChild<QFileDialog *>();
        QVERIFY(fileDialog);
        fileDialog->selectFile(importPath);
        QVERIFY(QMetaObject::invokeMethod(fileDialog, "accept", Qt::DirectConnection));
        QTimer::singleShot(0, &dialog, [&dialog] {
            auto *inputDialog = dialog.findChild<QInputDialog *>();
            QVERIFY(inputDialog);
            inputDialog->setTextValue(QStringLiteral("cloudflare"));
            QVERIFY(QMetaObject::invokeMethod(inputDialog, "accept", Qt::DirectConnection));
        });
    });
    QVERIFY(QMetaObject::invokeMethod(&dialog, "chooseCloudRangeImport", Qt::DirectConnection));
    QCOMPARE(importSignals.size(), 1);
    QCOMPARE(importSignals.first().at(0).toString(), importPath);
    QCOMPARE(importSignals.first().at(1).toString(), QStringLiteral("cloudflare"));
}

void ResultWidgetTest::advancedDialogUsesEngineForCloudDatasetStatusAndRefresh()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    AdvancedDialog dialog;
    auto *status = dialog.findChild<QLabel *>(QStringLiteral("cloudRangeStatusLabel"));
    auto *refresh = dialog.findChild<QPushButton *>(QStringLiteral("refreshCloudRangesButton"));
    QVERIFY(status && refresh);
    QSignalSpy requests(&engine, &EngineClient::progressReceived);

    dialog.setEngineClient(&engine);
    QTRY_COMPARE(requests.size(), 1);
    QCOMPARE(requests.at(0).at(0).toJsonObject().value(QStringLiteral("method")).toString(), QStringLiteral("data.status"));
    emit engine.responseReceived(requestId(requests, 0), QStringLiteral("data.status"), QJsonObject{
        {QStringLiteral("providers"), QJsonArray{QJsonObject{
            {QStringLiteral("provider"), QStringLiteral("aws")},
            {QStringLiteral("count"), 17},
        }}},
    });
    QVERIFY(status->text().contains(QStringLiteral("aws")));
    QVERIFY(status->text().contains(QStringLiteral("17")));

    refresh->click();
    QTRY_COMPARE(requests.size(), 2);
    QCOMPARE(requests.at(1).at(0).toJsonObject().value(QStringLiteral("method")).toString(), QStringLiteral("data.refresh"));
    emit engine.responseReceived(requestId(requests, 1), QStringLiteral("data.refresh"), QJsonObject{
        {QStringLiteral("providers"), QJsonArray{QJsonObject{
            {QStringLiteral("provider"), QStringLiteral("gcp")},
            {QStringLiteral("count"), 23},
        }}},
        {QStringLiteral("warnings"), QJsonArray{QStringLiteral("one feed unavailable")}},
    });
    QVERIFY(status->text().contains(QStringLiteral("gcp")));
    QVERIFY(status->text().contains(QStringLiteral("one feed unavailable")));
}

void ResultWidgetTest::batchStreamsItemsFiltersSortsRetriesAndRedactsExports()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    BatchWindow batch(&engine);
    auto *targets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    auto *search = batch.findChild<QLineEdit *>(QStringLiteral("batchSearch"));
    auto *statusFilter = batch.findChild<QComboBox *>(QStringLiteral("batchStatusFilter"));
    auto *privacy = batch.findChild<QCheckBox *>(QStringLiteral("batchPrivacyRedact"));
    QVERIFY(targets && table && search && statusFilter && privacy);

    const QString gamma = QStringLiteral("gamma.example");
    const QString beta = QStringLiteral("beta.example");
    const QString alpha = QStringLiteral("alpha.example");
    targets->setPlainText(QStringList{gamma, beta, alpha}.join(QLatin1Char('\n')));
    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);
    const QString firstRun = requestId(requests, 0);

    const auto completeItem = [](const QString &input, const QString &registrar, const QString &summary) {
        return QJsonObject{
            {QStringLiteral("input"), input},
            {QStringLiteral("report"), QJsonObject{
                {QStringLiteral("registration"), QJsonObject{
                    {QStringLiteral("object"), QJsonObject{{QStringLiteral("registrar"), registrar}}},
                    {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
                }},
                {QStringLiteral("investigation"), QJsonObject{{QStringLiteral("summary"), summary}}},
            }},
        };
    };
    const auto partialItem = [](const QString &input) {
        return QJsonObject{
            {QStringLiteral("input"), input},
            {QStringLiteral("report"), QJsonObject{
                {QStringLiteral("registration"), QJsonObject{
                    {QStringLiteral("object"), QJsonObject{{QStringLiteral("registrar"), QStringLiteral("Gamma Registrar")}}},
                }},
                {QStringLiteral("errors"), QJsonArray{QJsonObject{{QStringLiteral("message"), QStringLiteral("partial failure")}}}},
            }},
        };
    };
    const auto itemNotification = [](const QString &id, int index, int completed, const QJsonObject &item) {
        return QJsonObject{
            {QStringLiteral("request_id"), id},
            {QStringLiteral("index"), index},
            {QStringLiteral("completed"), completed},
            {QStringLiteral("total"), 3},
            {QStringLiteral("item"), item},
        };
    };
    const QJsonObject betaFailed = batchItem(beta, QStringLiteral("beta offline"));
    emit engine.itemReceived(itemNotification(firstRun, 1, 1, betaFailed));
    QCOMPARE(batchCell(table, batchRowForTarget(table, beta), BatchTableModel::StateColumn).toString(), QStringLiteral("Failed"));

    statusFilter->setCurrentIndex(statusFilter->findData(BatchTableModel::ErrorStatus));
    QCOMPARE(table->model()->rowCount(), 1);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), beta);
    statusFilter->setCurrentIndex(statusFilter->findData(BatchTableModel::PendingStatus));
    QCOMPARE(table->model()->rowCount(), 2);
    statusFilter->setCurrentIndex(statusFilter->findData(-1));

    const QJsonObject gammaPartial = partialItem(gamma);
    const QJsonObject alphaComplete = completeItem(alpha, QStringLiteral("Alpha Registrar"), QStringLiteral("AlphaStack"));
    finishRun(&engine, firstRun, {gammaPartial, betaFailed, alphaComplete}, QStringLiteral("streamed-result"));
    QCOMPARE(table->model()->rowCount(), 3);

    search->setText(QStringLiteral("alpha registrar"));
    QCOMPARE(table->model()->rowCount(), 1);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), alpha);
    search->setText(QStringLiteral("alphastack"));
    QCOMPARE(table->model()->rowCount(), 1);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), alpha);
    search->clear();

    statusFilter->setCurrentIndex(statusFilter->findData(BatchTableModel::PartialStatus));
    QCOMPARE(table->model()->rowCount(), 1);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), gamma);
    statusFilter->setCurrentIndex(statusFilter->findData(BatchTableModel::OkStatus));
    QCOMPARE(table->model()->rowCount(), 1);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), alpha);
    statusFilter->setCurrentIndex(statusFilter->findData(-1));

    table->sortByColumn(BatchTableModel::TargetColumn, Qt::AscendingOrder);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), alpha);
    QCOMPARE(batchCell(table, 1, BatchTableModel::TargetColumn).toString(), beta);
    QCOMPARE(batchCell(table, 2, BatchTableModel::TargetColumn).toString(), gamma);

    QVERIFY(QMetaObject::invokeMethod(&batch, "retryFailed", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    QCOMPARE(requestParams(requests, 1).value(QStringLiteral("replace_indices")).toArray(), QJsonArray({0, 1}));
    const QString retryRun = requestId(requests, 1);
    const QJsonObject betaFixed = completeItem(beta, QStringLiteral("Beta Registrar"), QStringLiteral("BetaStack"));
    emit engine.itemReceived(itemNotification(retryRun, 1, 2, betaFixed));
    QCOMPARE(batchCell(table, batchRowForTarget(table, beta), BatchTableModel::StateColumn).toString(), QStringLiteral("Complete"));
    finishRun(&engine, retryRun, {gammaPartial, betaFixed, alphaComplete}, QStringLiteral("retry-result"));

    privacy->setChecked(true);
    QTemporaryDir exportDir;
    QVERIFY(exportDir.isValid());
    const QString exportPath = exportDir.filePath(QStringLiteral("private.json"));
    selectExportPath(&batch, "exportResults", exportPath);
    QTRY_COMPARE(requests.size(), 3);
    const QJsonObject exportParams = requestParams(requests, 2);
    QCOMPARE(exportParams.value(QStringLiteral("token")).toString(), QStringLiteral("retry-result"));
    QVERIFY(exportParams.value(QStringLiteral("privacy_redact")).toBool());
    emit engine.responseReceived(requestId(requests, 2), QStringLiteral("export"),
                                  QJsonObject{{QStringLiteral("content"), QStringLiteral("redacted")}});
    QFile exported(exportPath);
    QVERIFY(exported.open(QIODevice::ReadOnly));
    QCOMPARE(exported.readAll(), QByteArray("redacted"));
}

void ResultWidgetTest::batchModelAndProxyScaleToOneThousandRows()
{
    BatchTableModel model;
    QStringList targets;
    targets.reserve(1000);
    for (int index = 0; index < 1000; ++index)
        targets.append(QStringLiteral("target-%1").arg(index, 4, 10, QLatin1Char('0')));
    model.setTargets(targets);
    QCOMPARE(model.rowCount(), 1000);
    QCOMPARE(model.data(model.index(0, BatchTableModel::StateColumn)).toString(), QStringLiteral("Queued"));
    QCOMPARE(model.data(model.index(0, BatchTableModel::StateColumn), BatchTableModel::StatusCategoryRole).toInt(),
             BatchTableModel::PendingStatus);

    for (int index = 0; index < targets.size(); ++index) {
        const QString input = targets.at(index);
        model.setItem(index, batchItem(input, index == 999 ? QStringLiteral("last failed") : QString()));
    }
    QCOMPARE(model.data(model.index(999, BatchTableModel::StateColumn)).toString(), QStringLiteral("Failed"));

    BatchFilterProxyModel proxy;
    proxy.setSourceModel(&model);
    proxy.setStatusFilter(BatchTableModel::OkStatus);
    QCOMPARE(proxy.rowCount(), 999);
    proxy.setStatusFilter(BatchTableModel::ErrorStatus);
    QCOMPARE(proxy.rowCount(), 1);
    proxy.setStatusFilter(-1);
    proxy.setSearchText(QStringLiteral("target-0999"));
    QCOMPARE(proxy.rowCount(), 1);
    QCOMPARE(proxy.index(0, BatchTableModel::TargetColumn).data().toString(), QStringLiteral("target-0999"));
    proxy.setSearchText({});
    proxy.sort(BatchTableModel::TargetColumn, Qt::AscendingOrder);
    QCOMPARE(proxy.index(0, BatchTableModel::TargetColumn).data().toString(), QStringLiteral("target-0000"));
    QCOMPARE(proxy.index(999, BatchTableModel::TargetColumn).data().toString(), QStringLiteral("target-0999"));
}

void ResultWidgetTest::batchCountsAllDNSSectionsDistinguishesPartialAndTracksSortedRows()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    BatchWindow batch(&engine);
    auto *targets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    QPushButton *retry = nullptr;
    for (auto *button : batch.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Retry Failed"))
            retry = button;
    }
    QVERIFY(targets && table && retry);

    const QString partialHost = QStringLiteral("z-partial.example");
    const QString failedHost = QStringLiteral("a-failed.example");
    const QString completeHost = QStringLiteral("m-complete.example");
    targets->setPlainText(partialHost + QLatin1Char('\n') + failedHost + QLatin1Char('\n') + completeHost);

    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);

    const auto makeRecord = [](const QString &type, const QString &name, int ttl, const QString &value) {
        return QJsonObject{{QStringLiteral("type"), type}, {QStringLiteral("name"), name},
                           {QStringLiteral("ttl"), ttl}, {QStringLiteral("value"), value}};
    };
    const QJsonObject partialDns{
        {QStringLiteral("inventory"), QJsonObject{{QStringLiteral("records"), QJsonArray{
            makeRecord(QStringLiteral("A"), partialHost, 300, QStringLiteral("192.0.2.1")),
        }}}},
        {QStringLiteral("transfer"), QJsonObject{{QStringLiteral("records"), QJsonArray{
            makeRecord(QStringLiteral("TXT"), partialHost, 300, QStringLiteral("v=spf1 -all")),
        }}}},
        {QStringLiteral("messages"), QJsonArray{QJsonObject{
            {QStringLiteral("answer"), QJsonArray{
                makeRecord(QStringLiteral("A"), partialHost + QLatin1Char('.'), 120, QStringLiteral("192.0.2.1")),
                makeRecord(QStringLiteral("AAAA"), partialHost, 300, QStringLiteral("2001:db8::1")),
            }},
            {QStringLiteral("authority"), QJsonArray{
                makeRecord(QStringLiteral("NS"), partialHost, 600, QStringLiteral("ns1.example.")),
            }},
            {QStringLiteral("additional"), QJsonArray{
                makeRecord(QStringLiteral("A"), QStringLiteral("ns1.example"), 600, QStringLiteral("192.0.2.53")),
            }},
        }}},
        {QStringLiteral("remote"), QJsonArray{QJsonObject{
            {QStringLiteral("answers"), QJsonArray{
                makeRecord(QStringLiteral("MX"), partialHost, 300, QStringLiteral("10 mail.example.")),
            }},
        }}},
    };
    const QJsonObject partialItem{
        {QStringLiteral("input"), partialHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("dns"), partialDns},
            {QStringLiteral("errors"), QJsonArray{QJsonObject{{QStringLiteral("message"), QStringLiteral("registration timeout")}}}},
        }},
    };
    const QJsonObject completeItem{
        {QStringLiteral("input"), completeHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("registration"), QJsonObject{
                {QStringLiteral("object"), QJsonObject{{QStringLiteral("registrar"), QStringLiteral("Example Registrar")}}},
                {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
            }},
        }},
    };

    finishRun(&engine, requestId(requests, 0),
              {partialItem, batchItem(failedHost, QStringLiteral("offline")), completeItem},
              QStringLiteral("result-1"));

    const auto rowForTarget = [table](const QString &name) {
        return batchRowForTarget(table, name);
    };

    const int partialRow = rowForTarget(partialHost);
    const int failedRow = rowForTarget(failedHost);
    const int completeRow = rowForTarget(completeHost);
    QVERIFY(partialRow >= 0 && failedRow >= 0 && completeRow >= 0);
    QCOMPARE(batchCell(table, partialRow, BatchTableModel::StateColumn).toString(), QStringLiteral("Partial"));
    QCOMPARE(batchCell(table, partialRow, BatchTableModel::DnsRecordsColumn).toInt(), 6);
    QCOMPARE(batchCell(table, partialRow, BatchTableModel::ErrorColumn).toString(), QStringLiteral("registration timeout"));
    QCOMPARE(batchCell(table, failedRow, BatchTableModel::StateColumn).toString(), QStringLiteral("Failed"));
    QCOMPARE(batchCell(table, completeRow, BatchTableModel::StateColumn).toString(), QStringLiteral("Complete"));
    QVERIFY(retry->isEnabled());

    table->sortByColumn(BatchTableModel::TargetColumn, Qt::AscendingOrder);
    QCOMPARE(batchCell(table, 0, BatchTableModel::TargetColumn).toString(), failedHost);
    QCOMPARE(batchCell(table, 1, BatchTableModel::TargetColumn).toString(), completeHost);
    QCOMPARE(batchCell(table, 2, BatchTableModel::TargetColumn).toString(), partialHost);

    QVERIFY(QMetaObject::invokeMethod(&batch, "retryFailed", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    QCOMPARE(requestParams(requests, 1).value(QStringLiteral("replace_indices")).toArray(), QJsonArray({0, 1}));

    const QJsonObject fixedPartial{
        {QStringLiteral("input"), partialHost},
        {QStringLiteral("report"), QJsonObject{{QStringLiteral("dns"), partialDns}}},
    };
    finishRun(&engine, requestId(requests, 1),
              {fixedPartial, batchItem(failedHost), completeItem},
              QStringLiteral("result-2"));

    QCOMPARE(batchCell(table, rowForTarget(partialHost), BatchTableModel::StateColumn).toString(), QStringLiteral("Complete"));
    QCOMPARE(batchCell(table, rowForTarget(partialHost), BatchTableModel::DnsRecordsColumn).toInt(), 6);
    QCOMPARE(batchCell(table, rowForTarget(failedHost), BatchTableModel::StateColumn).toString(), QStringLiteral("Complete"));
    QCOMPARE(batchCell(table, rowForTarget(completeHost), BatchTableModel::StateColumn).toString(), QStringLiteral("Complete"));
    QVERIFY(!retry->isEnabled());
}

void ResultWidgetTest::batchDoesNotMarkEmptyShellsAsPartial()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    BatchWindow batch(&engine);
    auto *targets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    QVERIFY(targets && table);

    const QString emptyDnsHost = QStringLiteral("empty-dns.example");
    const QString failedMsgHost = QStringLiteral("failed-msg.example");
    const QString emptyDiagHost = QStringLiteral("empty-diag.example");
    const QString emptyInvHost = QStringLiteral("empty-inv.example");
    targets->setPlainText(QStringList{emptyDnsHost, failedMsgHost, emptyDiagHost, emptyInvHost}.join(QLatin1Char('\n')));

    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);

    const QJsonArray err{QJsonObject{{QStringLiteral("message"), QStringLiteral("operation failed")}}};
    const QJsonObject emptyDnsItem{
        {QStringLiteral("input"), emptyDnsHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("dns"), QJsonObject{{QStringLiteral("mode"), QStringLiteral("query")}}},
            {QStringLiteral("errors"), err},
        }},
    };
    const QJsonObject failedMsgItem{
        {QStringLiteral("input"), failedMsgHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("dns"), QJsonObject{
                {QStringLiteral("mode"), QStringLiteral("query")},
                {QStringLiteral("messages"), QJsonArray{QJsonObject{
                    {QStringLiteral("name"), failedMsgHost},
                    {QStringLiteral("type"), QStringLiteral("A")},
                    {QStringLiteral("error"), QStringLiteral("i/o timeout")},
                }}},
            }},
            {QStringLiteral("errors"), err},
        }},
    };
    const QJsonObject emptyDiagItem{
        {QStringLiteral("input"), emptyDiagHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("diagnosis"), QJsonObject{
                {QStringLiteral("domain"), emptyDiagHost},
                {QStringLiteral("dns"), QJsonObject{
                    {QStringLiteral("mode"), QStringLiteral("inventory")},
                    {QStringLiteral("inventory"), QJsonObject{{QStringLiteral("method"), QStringLiteral("inventory")}}},
                }},
                {QStringLiteral("policies"), QJsonObject{}},
            }},
            {QStringLiteral("errors"), err},
        }},
    };
    const QJsonObject emptyInvItem{
        {QStringLiteral("input"), emptyInvHost},
        {QStringLiteral("report"), QJsonObject{
            {QStringLiteral("investigation"), QJsonObject{{QStringLiteral("domain"), emptyInvHost}}},
            {QStringLiteral("errors"), err},
        }},
    };

    finishRun(&engine, requestId(requests, 0),
              {emptyDnsItem, failedMsgItem, emptyDiagItem, emptyInvItem},
              QStringLiteral("result-empty-shells"));

    QCOMPARE(table->model()->rowCount(), 4);
    for (int row = 0; row < table->model()->rowCount(); ++row)
        QCOMPARE(batchCell(table, row, BatchTableModel::StateColumn).toString(), QStringLiteral("Failed"));
    QCOMPARE(batch.statusBar()->currentMessage(), QStringLiteral("Batch complete: 4 failures."));
}

void ResultWidgetTest::batchAndMainWindowFetchOmittedRawOnDemand()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    auto *engine = window.findChild<EngineClient *>();
    auto *target = window.centralWidget()->findChild<QLineEdit *>();
    auto *mainResult = window.findChild<ResultWidget *>();
    QVERIFY(engine && target && mainResult);
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QTRY_VERIFY(engine->isReady());

    const auto makeOmittedRawItem = [](const QString &host) {
        return QJsonObject{
            {QStringLiteral("input"), host},
            {QStringLiteral("report"), QJsonObject{
                {QStringLiteral("schema_version"), 5},
                {QStringLiteral("operation"), QStringLiteral("registration")},
                {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), host}}},
                {QStringLiteral("registration"), QJsonObject{
                    {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("whois")}}},
                    {QStringLiteral("object"), QJsonObject{{QStringLiteral("name"), host}}},
                }},
            }},
            {QStringLiteral("raw_omitted"), true},
            {QStringLiteral("raw_available"), true},
        };
    };

    const QString mainHost = QStringLiteral("raw-main.example");
    target->setText(mainHost);
    QTRY_COMPARE(requests.size(), 1);
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("parse"),
                                  parsedTarget(mainHost, QStringLiteral("registrable_domain")));
    QTest::keyClick(target, Qt::Key_Return);
    QTRY_COMPARE(requests.size(), 2);

    finishRun(engine, requestId(requests, 1), QJsonArray{makeOmittedRawItem(mainHost)}, QStringLiteral("tok-main"));
    QVERIFY(!mainResult->hasRawSource());
    QTRY_COMPARE(requests.size(), 3);
    QCOMPARE(requests.at(2).at(0).toJsonObject().value(QStringLiteral("method")).toString(), QStringLiteral("raw"));
    QCOMPARE(requestParams(requests, 2).value(QStringLiteral("token")).toString(), QStringLiteral("tok-main"));
    QCOMPARE(requestParams(requests, 2).value(QStringLiteral("index")).toInt(), 0);

    const QString mainRaw = QStringLiteral("Domain Name: RAW-MAIN.EXAMPLE\n");
    emit engine->responseReceived(
        requestId(requests, 2), QStringLiteral("raw"),
        QJsonObject{
            {QStringLiteral("token"), QStringLiteral("tok-main")},
            {QStringLiteral("index"), 0},
            {QStringLiteral("input"), mainHost},
            {QStringLiteral("raw_sources"), QJsonArray{QJsonObject{
                {QStringLiteral("protocol"), QStringLiteral("whois")},
                {QStringLiteral("endpoint"), QStringLiteral("whois.example")},
                {QStringLiteral("content"), mainRaw},
            }}},
        });
    QVERIFY(mainResult->hasRawSource());
    QCOMPARE(mainResult->currentRawSource(), mainRaw);

    BatchWindow batch(engine);
    auto *batchTargets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableView *>(QStringLiteral("batchResultsTable"));
    auto *batchResult = batch.findChild<ResultWidget *>();
    QVERIFY(batchTargets && table && batchResult);

    const QString firstHost = QStringLiteral("first-raw.example");
    const QString secondHost = QStringLiteral("second-raw.example");
    batchTargets->setPlainText(firstHost + QLatin1Char('\n') + secondHost);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 4);

    finishRun(engine, requestId(requests, 3),
              {makeOmittedRawItem(firstHost), makeOmittedRawItem(secondHost)},
              QStringLiteral("tok-batch"));
    QTRY_COMPARE(requests.size(), 5);
    QCOMPARE(requests.at(4).at(0).toJsonObject().value(QStringLiteral("method")).toString(), QStringLiteral("raw"));
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("token")).toString(), QStringLiteral("tok-batch"));
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("index")).toInt(), 0);

    const QString firstRaw = QStringLiteral("Domain Name: FIRST-RAW.EXAMPLE\n");
    emit engine->responseReceived(
        requestId(requests, 4), QStringLiteral("raw"),
        QJsonObject{
            {QStringLiteral("token"), QStringLiteral("tok-batch")},
            {QStringLiteral("index"), 0},
            {QStringLiteral("input"), firstHost},
            {QStringLiteral("raw_sources"), QJsonArray{QJsonObject{
                {QStringLiteral("protocol"), QStringLiteral("whois")},
                {QStringLiteral("endpoint"), QStringLiteral("whois.example")},
                {QStringLiteral("content"), firstRaw},
            }}},
        });
    QVERIFY(batchResult->hasRawSource());
    QCOMPARE(batchResult->currentRawSource(), firstRaw);

    const auto rowForTarget = [table](const QString &name) {
        return batchRowForTarget(table, name);
    };
    const int secondRow = rowForTarget(secondHost);
    QVERIFY(secondRow >= 0);
    table->selectRow(secondRow);
    QTRY_COMPARE(requests.size(), 6);
    QCOMPARE(requests.at(5).at(0).toJsonObject().value(QStringLiteral("method")).toString(), QStringLiteral("raw"));
    QCOMPARE(requestParams(requests, 5).value(QStringLiteral("token")).toString(), QStringLiteral("tok-batch"));
    QCOMPARE(requestParams(requests, 5).value(QStringLiteral("index")).toInt(), 1);

    const QString limitError = QStringLiteral("raw response exceeds the desktop JSON-RPC frame limit");
    emit engine->requestFailed(requestId(requests, 5), QStringLiteral("raw"), limitError);
    QVERIFY(!batchResult->hasRawSource());
    QCOMPARE(batch.statusBar()->currentMessage(), limitError);

    const int firstRow = rowForTarget(firstHost);
    QVERIFY(firstRow >= 0);
    table->selectRow(firstRow);
    QCOMPARE(batchResult->currentRawSource(), firstRaw);
    QTest::qWait(50);
    QCOMPARE(requests.size(), 6);
}

void ResultWidgetTest::compareRequiresTwoUsableResponses()
{
    ResultWidget widget;
    const auto compareTable = [&widget]() -> QTableWidget * {
        return widget.findChild<QTableWidget *>(QStringLiteral("compareTable"));
    };

    const QJsonObject singleUsableReport{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("dns.compare")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("dns"), QJsonObject{
            {QStringLiteral("mode"), QStringLiteral("compare")},
            {QStringLiteral("messages"), QJsonArray{
                QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                            {QStringLiteral("type"), QStringLiteral("A")},
                            {QStringLiteral("class"), QStringLiteral("IN")},
                            {QStringLiteral("resolver"), QStringLiteral("system")},
                            {QStringLiteral("rcode"), QStringLiteral("NOERROR")},
                            {QStringLiteral("transport"), QStringLiteral("udp")}},
                QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                            {QStringLiteral("type"), QStringLiteral("A")},
                            {QStringLiteral("class"), QStringLiteral("IN")},
                            {QStringLiteral("resolver"), QStringLiteral("udp://1.1.1.1:53")},
                            {QStringLiteral("error"), QStringLiteral("i/o timeout")}},
            }},
        }},
    };
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), singleUsableReport}});
    QTableWidget *compare = compareTable();
    QVERIFY(compare);
    QCOMPARE(compare->rowCount(), 2);
    QHash<QString, QString> resultsByResolver;
    for (int row = 0; row < compare->rowCount(); ++row)
        resultsByResolver.insert(compare->item(row, 1)->text(), compare->item(row, 2)->text());
    QCOMPARE(resultsByResolver.value(QStringLiteral("system")), QStringLiteral("Single response"));
    QCOMPARE(resultsByResolver.value(QStringLiteral("udp://1.1.1.1:53")), QStringLiteral("Failed"));

    const QJsonObject emptyCompareReport{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("dns.compare")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("mode"), QStringLiteral("compare")}}},
    };
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), emptyCompareReport}});
    QCOMPARE(compare->rowCount(), 1);
    QCOMPARE(compare->item(0, 2)->text(), QStringLiteral("No comparable responses"));
}

void ResultWidgetTest::mainWindowDefaultsDNSQueryBySubjectKind()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    auto *engine = window.findChild<EngineClient *>();
    auto *target = window.centralWidget()->findChild<QLineEdit *>();
    QVERIFY(engine && target);
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QTRY_VERIFY(engine->isReady());

    auto *bar = window.findChild<QWidget *>("dnsWorkbench");
    auto *run = window.findChild<QPushButton *>("runDNS");
    QVERIFY(bar && run && bar->isHidden());
    QVERIFY(QMetaObject::invokeMethod(&window, "runDNSQuery"));
    QVERIFY(!bar->isHidden());
    QVERIFY(!window.findChild<QInputDialog *>());
    for (const auto &type : QStringLiteral("A AAAA MX TXT NS SOA CAA HTTPS DNSKEY DS TLSA PTR").split(' ')) {
        auto *chip = bar->findChild<QPushButton *>("dnsType" + type);
        QVERIFY(chip && chip->isCheckable());
    }

    const QString ipTarget = QStringLiteral("192.0.2.1");
    target->setText(ipTarget);
    QTRY_COMPARE(requests.size(), 1);
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("parse"),
                                  parsedTarget(ipTarget, QStringLiteral("ip")));

    QVERIFY(bar->findChild<QPushButton *>("dnsTypePTR")->isChecked());
    run->click();
    QTRY_COMPARE(requests.size(), 2);
    QCOMPARE(requestParams(requests, 1).value(QStringLiteral("dns")).toObject().value(QStringLiteral("types")).toArray(),
             QJsonArray{QStringLiteral("PTR")});
    finishRun(engine, requestId(requests, 1), QJsonArray{batchItem(ipTarget)}, QStringLiteral("result-1"));

    const QString domainTarget = QStringLiteral("example.com");
    target->setText(domainTarget);
    QTRY_COMPARE(requests.size(), 3);
    emit engine->responseReceived(requestId(requests, 2), QStringLiteral("parse"),
                                  parsedTarget(domainTarget, QStringLiteral("registrable_domain")));

    QVERIFY(!bar->findChild<QPushButton *>("dnsTypePTR")->isChecked());
    run->click();
    QTRY_COMPARE(requests.size(), 4);
    QCOMPARE(requestParams(requests, 3).value(QStringLiteral("dns")).toObject().value(QStringLiteral("types")).toArray(),
             QJsonArray({QStringLiteral("A"), QStringLiteral("AAAA")}));
    finishRun(engine, requestId(requests, 3), QJsonArray{batchItem(domainTarget)}, QStringLiteral("result-2"));
    bar->findChild<QPushButton *>("dnsTypeTXT")->click();
    bar->findChild<QLineEdit *>("dnsCustomTypes")->setText("srv, txt NAPTR");
    bar->findChild<QComboBox *>("dnsResolver")->setCurrentText("system");
    bar->findChild<QCheckBox *>("dnssecToggle")->setChecked(true);
    run->click();
    QTRY_COMPARE(requests.size(), 5);
    const auto dns = requestParams(requests, 4)["dns"].toObject();
    QCOMPARE(dns["types"].toArray(), QJsonArray({"A", "AAAA", "TXT", "SRV", "NAPTR"}));
    QCOMPARE(dns["resolvers"].toArray(), QJsonArray{"system"});
    QVERIFY(dns["edns"].toObject()["dnssec"].toBool());
    finishRun(engine, requestId(requests, 4), {batchItem(domainTarget)}, "result-3");
    target->clear();
    QVERIFY(!run->isEnabled());
    QPushButton *toggle = nullptr;
    for (auto *button : window.centralWidget()->findChildren<QPushButton *>()) {
        if (button->text() == "DNS Query")
            toggle = button;
    }
    QVERIFY(toggle && toggle->isEnabled() && toggle->isChecked());
    toggle->click();
    QVERIFY(bar->isHidden() && !toggle->isChecked());
    toggle->click();
    QVERIFY(!bar->isHidden() && !run->isEnabled());
}

void ResultWidgetTest::serializesResearchLinkSelection()
{
    AdvancedDialog dialog;
    dialog.setInvestigationLinkProviders(QJsonArray{
        QJsonObject{{QStringLiteral("id"), QStringLiteral("otx")},
                    {QStringLiteral("label"), QStringLiteral("AlienVault OTX")},
                    {QStringLiteral("purpose"), QStringLiteral("Threat context")},
                    {QStringLiteral("tier"), QStringLiteral("core")},
                    {QStringLiteral("targets"), QJsonArray{QStringLiteral("domain"), QStringLiteral("ipv4")}}},
    });
    dialog.setOptions(QJsonObject{{QStringLiteral("investigation"), QJsonObject{
        {QStringLiteral("link_providers"), QJsonArray{QStringLiteral("all")}},
    }}});
    QCOMPARE(dialog.options().value(QStringLiteral("investigation")).toObject()
                 .value(QStringLiteral("link_providers")).toArray().first().toString(), QStringLiteral("all"));

    dialog.setOptions(QJsonObject{{QStringLiteral("investigation"), QJsonObject{
        {QStringLiteral("external_link_template"), QStringLiteral("off")},
    }}});
    const QJsonObject disabled = dialog.options().value(QStringLiteral("investigation")).toObject();
    QCOMPARE(disabled.value(QStringLiteral("external_link_template")).toString(), QStringLiteral("off"));
    QVERIFY(!disabled.contains(QStringLiteral("link_providers")));
}

void ResultWidgetTest::displaysTargetAndDNS()
{
    ResultWidget widget;
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("A")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")}};
    const QJsonObject result{{QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                             {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
                             {QStringLiteral("object"), QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")}}},
                             {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{record}}}}};
    const QJsonObject item{{QStringLiteral("input"), QStringLiteral("example.com")},
                           {QStringLiteral("result"), result}};
    widget.setItem(item);
    QCOMPARE(widget.currentTarget(), QStringLiteral("example.com"));
    QCOMPARE(widget.dnsRowCount(), 1);
    widget.showDNSTab();
    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    QCOMPARE(tabs->tabText(tabs->currentIndex()), QStringLiteral("DNS"));
    QVERIFY(widget.fullResultText().contains(QStringLiteral("example.com")));

    QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
    QVERIFY(dns);
    QCOMPARE(dns->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(dns->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(dns->contextMenuPolicy(), Qt::CustomContextMenu);
    dns->selectionModel()->select(
        QItemSelection(dns->model()->index(0, 0), dns->model()->index(0, 3)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("A\texample.com\t300\t192.0.2.1"));
    QVERIFY(widget.hasSelection());

    const QPlainTextEdit *raw = widget.findChild<QPlainTextEdit *>("rawText");
    QVERIFY(raw);
    QCOMPARE(raw->lineWrapMode(), QPlainTextEdit::WidgetWidth);
    QCOMPARE(raw->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
}

void ResultWidgetTest::displaysSchemaV5WorkbenchTabs()
{
    ResultWidget widget;
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("MX")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("10 mail.example.com")}};
    const QJsonObject difference{{QStringLiteral("resolver"), QStringLiteral("udp://1.1.1.1")},
                                 {QStringLiteral("missing"), QJsonArray{QStringLiteral("A 192.0.2.1")}}};
    const QJsonObject hop{{QStringLiteral("zone"), QStringLiteral("com")},
                          {QStringLiteral("server"), QStringLiteral("192.0.2.53")},
                          {QStringLiteral("rcode"), QStringLiteral("NOERROR")}};
    const QJsonObject finding{{QStringLiteral("severity"), QStringLiteral("pass")},
                              {QStringLiteral("title"), QStringLiteral("DNS inventory")},
                              {QStringLiteral("summary"), QStringLiteral("Collected public DNS records.")}};
    const QJsonObject report{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("diagnose")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")},
                                                  {QStringLiteral("kind"), QStringLiteral("registrable_domain")}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("messages"), QJsonArray{QJsonObject{{QStringLiteral("answer"), QJsonArray{record}}}}},
                                             {QStringLiteral("differences"), QJsonArray{difference}}}},
        {QStringLiteral("diagnosis"), QJsonObject{{QStringLiteral("delegation"), QJsonObject{{QStringLiteral("trace"), QJsonArray{hop}}}},
                                                   {QStringLiteral("findings"), QJsonArray{finding}},
                                                   {QStringLiteral("http"), QJsonArray{QJsonObject{{QStringLiteral("url"), QStringLiteral("https://example.com")},
                                                                                                  {QStringLiteral("status"), 200}}}}}}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report}});
    QCOMPARE(widget.currentTarget(), QStringLiteral("example.com"));
    QCOMPARE(widget.dnsRowCount(), 1);
    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    for (const QString &name : {QStringLiteral("DNS"), QStringLiteral("Compare"), QStringLiteral("Delegation"), QStringLiteral("Services"), QStringLiteral("Findings")}) {
        int index = -1;
        for (int candidate = 0; candidate < tabs->count(); ++candidate) {
            if (tabs->tabText(candidate) == name) {
                index = candidate;
                break;
            }
        }
        QVERIFY2(index >= 0 && tabs->isTabVisible(index), qPrintable(name));
    }
}

void ResultWidgetTest::displaysInvestigationStackAndRelatedTabs()
{
    ResultWidget widget;
    widget.resize(1100, 800);
    widget.show();
    widget.setInvestigationLinkProviders(QJsonArray{
        QJsonObject{{QStringLiteral("label"), QStringLiteral("BuiltWith")},
                    {QStringLiteral("purpose"), QStringLiteral("Technology profile")}},
        QJsonObject{{QStringLiteral("label"), QStringLiteral("Shodan")},
                    {QStringLiteral("purpose"), QStringLiteral("Observed services")}},
    });
    const QJsonObject evidence{{QStringLiteral("source"), QStringLiteral("http")},
                               {QStringLiteral("field"), QStringLiteral("homepage markup")},
                               {QStringLiteral("value"), QStringLiteral("WordPress asset paths")}};
    const QJsonObject component{{QStringLiteral("category"), QStringLiteral("web_application")},
                                {QStringLiteral("name"), QStringLiteral("WordPress")},
                                {QStringLiteral("role"), QStringLiteral("CMS")},
                                {QStringLiteral("version"), QStringLiteral("6.8")},
                                {QStringLiteral("traits"), QJsonArray{QStringLiteral("CMS")}},
                                {QStringLiteral("basis"), QJsonArray{QStringLiteral("asset_path"), QStringLiteral("meta")}},
                                {QStringLiteral("confidence"), QStringLiteral("high")},
                                {QStringLiteral("summary"), QStringLiteral("WordPress was identified from public homepage markup.")},
                                {QStringLiteral("evidence_total"), 3},
                                {QStringLiteral("evidence"), QJsonArray{evidence}}};
    const QJsonObject related{{QStringLiteral("provider"), QStringLiteral("otx")},
                              {QStringLiteral("hostname"), QStringLiteral("neighbor.example")},
                              {QStringLiteral("address"), QStringLiteral("192.0.2.1")},
                              {QStringLiteral("current"), QStringLiteral("stale")}};
    const QJsonObject domainLink{{QStringLiteral("label"), QStringLiteral("BuiltWith")},
                                 {QStringLiteral("type"), QStringLiteral("domain")},
                                 {QStringLiteral("value"), QStringLiteral("example.com")},
                                 {QStringLiteral("url"), QStringLiteral("https://builtwith.com/example.com")}};
    const QJsonObject ipLink{{QStringLiteral("label"), QStringLiteral("Shodan")},
                             {QStringLiteral("type"), QStringLiteral("ip")},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")},
                             {QStringLiteral("url"), QStringLiteral("https://www.shodan.io/host/192.0.2.1")}};
    const QJsonObject network{{QStringLiteral("address"), QStringLiteral("192.0.2.1")},
                              {QStringLiteral("provider"), QStringLiteral("Example Network")},
                              {QStringLiteral("links"), QJsonArray{ipLink}}};
    const QJsonObject homepage{
        {QStringLiteral("url"), QStringLiteral("https://example.com/")},
        {QStringLiteral("status"), 200},
        {QStringLiteral("http_version"), QStringLiteral("HTTP/2.0")},
        {QStringLiteral("content_encoding"), QStringLiteral("br")},
        {QStringLiteral("decoded_bytes"), 16384},
        {QStringLiteral("markup_analyzed"), true},
        {QStringLiteral("html_minification"), QStringLiteral("likely")},
        {QStringLiteral("assets"), QJsonObject{{QStringLiteral("scripts"), 4},
                                                  {QStringLiteral("potentially_blocking_scripts"), 1},
                                                  {QStringLiteral("stylesheets"), 2},
                                                  {QStringLiteral("images"), 3},
                                                  {QStringLiteral("third_party_origin_total"), 2}}},
        {QStringLiteral("metadata"), QJsonObject{{QStringLiteral("title"), true},
                                                    {QStringLiteral("meta_description"), true},
                                                    {QStringLiteral("canonical_url"), QStringLiteral("https://example.com/")},
                                                    {QStringLiteral("viewport"), true},
                                                    {QStringLiteral("h1_count"), 1},
                                                    {QStringLiteral("structured_data"), 1}}},
        {QStringLiteral("security"), QJsonObject{{QStringLiteral("https"), true},
                                                    {QStringLiteral("hsts"), true},
                                                    {QStringLiteral("csp"), true},
                                                    {QStringLiteral("frame_protection"), true},
                                                    {QStringLiteral("no_sniff"), true}}},
        {QStringLiteral("accessibility"), QJsonObject{{QStringLiteral("language"), true},
                                                         {QStringLiteral("images_missing_alt"), 1},
                                                         {QStringLiteral("form_controls"), 2},
                                                         {QStringLiteral("form_controls_missing_label"), 1}}},
    };
    const QJsonObject homepageFinding{{QStringLiteral("severity"), QStringLiteral("pass")},
                                       {QStringLiteral("title"), QStringLiteral("Homepage response")},
                                       {QStringLiteral("summary"), QStringLiteral("The homepage returned successfully.")}};
    const QJsonObject investigation{{QStringLiteral("domain"), QStringLiteral("example.com")},
                                    {QStringLiteral("summary"), QStringLiteral("Web: WordPress")},
                                    {QStringLiteral("components"), QJsonArray{component}},
                                    {QStringLiteral("homepage"), homepage},
                                    {QStringLiteral("networks"), QJsonArray{network}},
                                    {QStringLiteral("links"), QJsonArray{domainLink}},
                                    {QStringLiteral("related"), QJsonArray{related}},
                                    {QStringLiteral("related_total"), 7}};
    const QJsonObject report{{QStringLiteral("schema_version"), 5},
                             {QStringLiteral("operation"), QStringLiteral("investigate")},
                             {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                             {QStringLiteral("findings"), QJsonArray{homepageFinding}},
                             {QStringLiteral("investigation"), investigation}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report}});

    QCOMPARE(widget.relatedRowCount(), 1);
    QTreeWidget *stack = widget.findChild<QTreeWidget *>(QStringLiteral("stackTree"));
    QVERIFY(stack);
    QCOMPARE(stack->columnCount(), 4);
    QCOMPARE(stack->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(stack->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(stack->contextMenuPolicy(), Qt::CustomContextMenu);
    QVERIFY(stack->topLevelItemCount() >= 1);
    QTreeWidgetItem *technology = nullptr;
    for (int group = 0; group < stack->topLevelItemCount(); ++group) {
        for (int row = 0; row < stack->topLevelItem(group)->childCount(); ++row) {
            QTreeWidgetItem *candidate = stack->topLevelItem(group)->child(row);
            if (candidate->text(1) == QStringLiteral("WordPress 6.8"))
                technology = candidate;
        }
    }
    QVERIFY(technology);
    QCOMPARE(technology->childCount(), 0);
    stack->setCurrentItem(technology);
    QCoreApplication::processEvents();
    const QTableWidget *evidenceTable = widget.findChild<QTableWidget *>(QStringLiteral("stackEvidenceTable"));
    QVERIFY(evidenceTable);
    QCOMPARE(evidenceTable->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(evidenceTable->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(evidenceTable->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(evidenceTable->rowCount(), 1);
    QCOMPARE(evidenceTable->item(0, 3)->text(), QStringLiteral("WordPress asset paths"));
    const QLabel *detailTitle = widget.findChild<QLabel *>(QStringLiteral("stackDetailTitle"));
    const QLabel *detailSummary = widget.findChild<QLabel *>(QStringLiteral("stackDetailSummary"));
    QVERIFY(detailTitle && detailSummary);
    QCOMPARE(detailTitle->textFormat(), Qt::PlainText);
    QCOMPARE(detailSummary->textFormat(), Qt::PlainText);
    QVERIFY(detailTitle->textInteractionFlags().testFlag(Qt::TextSelectableByKeyboard));
    QVERIFY(detailSummary->textInteractionFlags().testFlag(Qt::TextSelectableByKeyboard));
    QCOMPARE(detailTitle->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(detailSummary->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(detailTitle->text(), QStringLiteral("WordPress 6.8"));
    QVERIFY(detailSummary->text().contains(QStringLiteral("Basis: asset_path, meta")));
    QVERIFY(detailSummary->text().contains(QStringLiteral("Showing 1 of 3 evidence signals")));
    for (int group = 0; group < stack->topLevelItemCount(); ++group)
        QVERIFY(stack->topLevelItem(group)->text(0) != QStringLiteral("Investigation links"));

    QTreeWidget *research = widget.findChild<QTreeWidget *>(QStringLiteral("researchTree"));
    QVERIFY(research);
    QCOMPARE(research->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(research->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(research->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(research->topLevelItemCount(), 2);
    QCOMPARE(research->topLevelItem(0)->text(0), QStringLiteral("Domain — example.com"));
    QCOMPARE(research->topLevelItem(0)->child(0)->text(0), QStringLiteral("BuiltWith"));
    QCOMPARE(research->topLevelItem(0)->child(0)->text(1), QStringLiteral("Technology profile"));
    research->setCurrentItem(research->topLevelItem(1)->child(0));
    QCoreApplication::processEvents();
    const QPushButton *openResearch = widget.findChild<QPushButton *>(QStringLiteral("openResearchButton"));
    const QPushButton *copyResearch = widget.findChild<QPushButton *>(QStringLiteral("copyResearchButton"));
    QVERIFY(openResearch && openResearch->isEnabled());
    QVERIFY(copyResearch && copyResearch->isEnabled());

    const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
    QVERIFY(overview);
    QVERIFY(overview->topLevelItemCount() >= 3);
    QCOMPARE(overview->topLevelItem(1)->text(0), QStringLiteral("Technology & infrastructure"));
    QCOMPARE(overview->topLevelItem(1)->child(0)->text(0), QStringLiteral("Web platform"));
    QCOMPARE(overview->topLevelItem(1)->child(0)->text(1), QStringLiteral("WordPress"));
    QCOMPARE(overview->topLevelItem(2)->text(0), QStringLiteral("Homepage observations"));
    QCOMPARE(overview->topLevelItem(2)->child(0)->text(0), QStringLiteral("Response"));
    QVERIFY(overview->topLevelItem(2)->child(1)->text(1).contains(QStringLiteral("4 scripts")));
    const QTableWidget *findings = widget.findChild<QTableWidget *>(QStringLiteral("findingsTable"));
    QVERIFY(findings);
    QCOMPARE(findings->rowCount(), 1);
    QCOMPARE(findings->item(0, 1)->text(), QStringLiteral("Homepage response"));
    QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    int stackTab = -1;
    int researchTab = -1;
    for (const QString &name : {QStringLiteral("Stack"), QStringLiteral("Research"), QStringLiteral("Related")}) {
        int index = -1;
        for (int candidate = 0; candidate < tabs->count(); ++candidate) {
            if (tabs->tabText(candidate) == name)
                index = candidate;
        }
        QVERIFY(index >= 0);
        QVERIFY(tabs->isTabVisible(index));
        if (name == QStringLiteral("Stack"))
            stackTab = index;
        else if (name == QStringLiteral("Research"))
            researchTab = index;
    }
    QCOMPARE(tabs->tabText(tabs->currentIndex()), QStringLiteral("Overview"));

    tabs->setCurrentIndex(stackTab);
    stack->selectionModel()->select(
        QItemSelection(stack->indexFromItem(technology, 1), stack->indexFromItem(technology, 2)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("WordPress 6.8\tCMS"));
    QVERIFY(widget.hasSelection());

    tabs->setCurrentIndex(researchTab);
    QTreeWidgetItem *builtWith = research->topLevelItem(0)->child(0);
    research->scrollToItem(builtWith);
    QCoreApplication::processEvents();
    research->selectionModel()->select(
        QItemSelection(research->indexFromItem(builtWith, 0), research->indexFromItem(builtWith, 1)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("BuiltWith\tTechnology profile"));

    const QRect builtWithRect = research->visualRect(research->indexFromItem(builtWith, 0));
    QVERIFY(!builtWithRect.isEmpty());
    QVERIFY(research->viewport()->rect().contains(builtWithRect.center()));

    bool openLinkFound = false;
    bool copyLinkFound = false;
    QTimer::singleShot(0, this, [&openLinkFound, &copyLinkFound] {
        if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
            QAction *copyLink = nullptr;
            for (QAction *action : menu->actions()) {
                if (action->text() == QStringLiteral("Open in Browser"))
                    openLinkFound = true;
                if (action->text() == QStringLiteral("Copy Link")) {
                    copyLinkFound = true;
                    copyLink = action;
                }
            }
            if (copyLink)
                QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                                  menu->actionGeometry(copyLink).center());
            else
                menu->close();
        }
    });
    QApplication::clipboard()->clear();
    emit research->customContextMenuRequested(builtWithRect.center());
    QTRY_VERIFY(copyLinkFound);
    QVERIFY(openLinkFound);
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("https://builtwith.com/example.com"));

    auto *relatedTable = widget.findChild<QTableWidget *>(QStringLiteral("relatedTable"));
    QVERIFY(relatedTable);
    tabs->setCurrentWidget(relatedTable);
    QSignalSpy investigations(&widget, &ResultWidget::investigateRequested);
    QTimer::singleShot(0, this, [&] {
        auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
        QVERIFY(menu);
        relatedTable->item(0, 0)->setText(QStringLiteral("changed.example"));
        QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                          menu->actionGeometry(menu->actions().first()).center());
    });
    emit relatedTable->customContextMenuRequested(relatedTable->visualItemRect(relatedTable->item(0, 0)).center());
    QTRY_COMPARE(investigations.size(), 1);
    QCOMPARE(investigations.first().first().toString(), QStringLiteral("neighbor.example"));
}

void ResultWidgetTest::wrapsAndRemembersAdjustableColumns()
{
    QSettings settings;
    settings.remove(QStringLiteral("result/layout-v1/dns"));
    {
        ResultWidget widget;
        QCoreApplication::processEvents();
        const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
        const QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
        QVERIFY(overview);
        QVERIFY(dns);
        QVERIFY(overview->wordWrap());
        QCOMPARE(overview->textElideMode(), Qt::ElideNone);
        QCOMPARE(overview->header()->sectionResizeMode(0), QHeaderView::Interactive);
        QVERIFY(dns->wordWrap());
        QCOMPARE(dns->textElideMode(), Qt::ElideNone);
        QCOMPARE(dns->horizontalHeader()->sectionResizeMode(3), QHeaderView::Interactive);
        dns->horizontalHeader()->resizeSection(3, 137);
        QCOMPARE(dns->horizontalHeader()->sectionSize(3), 137);
        const QByteArray expectedState = dns->horizontalHeader()->saveState();
        QTRY_COMPARE_WITH_TIMEOUT(
            QSettings().value(QStringLiteral("result/layout-v1/dns/state")).toByteArray(),
            expectedState, 1000);
    }
    settings.sync();
    {
        ResultWidget widget;
        const QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
        QVERIFY(dns);
        QTRY_COMPARE_WITH_TIMEOUT(dns->horizontalHeader()->sectionSize(3), 137, 1000);
    }
    settings.remove(QStringLiteral("result/layout-v1/dns"));
}

void ResultWidgetTest::deduplicatesEquivalentTimelineAndDNSRows()
{
    ResultWidget widget;
    const QJsonObject firstRecord{{QStringLiteral("type"), QStringLiteral("CNAME")},
                                  {QStringLiteral("name"), QStringLiteral("webmail.example.com")},
                                  {QStringLiteral("ttl"), 154},
                                  {QStringLiteral("value"), QStringLiteral("mail.example.com")}};
    QJsonObject agedRecord = firstRecord;
    agedRecord.insert(QStringLiteral("ttl"), 155);
    QJsonObject distinctRecord = firstRecord;
    distinctRecord.insert(QStringLiteral("value"), QStringLiteral("backup.example.com"));

    const QJsonArray events{
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registration")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("Registration")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("expiration")}, {QStringLiteral("date"), QStringLiteral("2027-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registrar expiration")}, {QStringLiteral("date"), QStringLiteral("2027-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registrar expiration")}, {QStringLiteral("date"), QStringLiteral("2028-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last changed")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:15:48Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("changed")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:15:48+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last update of RDAP database")}, {QStringLiteral("date"), QStringLiteral("2026-08-11T03:19:33Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last update of RDAP database")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("transfer")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38.123400Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("transfer")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38.123499Z")}},
    };
    const QJsonObject result{
        {QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
        {QStringLiteral("object"), QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")}, {QStringLiteral("events"), events}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{firstRecord, agedRecord, distinctRecord}}}},
    };
    widget.setItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")}, {QStringLiteral("result"), result}});
    QCOMPARE(widget.dnsRowCount(), 2);

    const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
    QVERIFY(overview);
    QTreeWidgetItem *timeline = nullptr;
    for (int row = 0; row < overview->topLevelItemCount(); ++row) {
        if (overview->topLevelItem(row)->text(0) == QStringLiteral("Timeline")) {
            timeline = overview->topLevelItem(row);
            break;
        }
    }
    QVERIFY(timeline);
    QCOMPARE(timeline->childCount(), 5);
    int databaseRows = 0;
    int transferRows = 0;
    for (int row = 0; row < timeline->childCount(); ++row) {
        const QTreeWidgetItem *event = timeline->child(row);
        if (event->text(0) == QStringLiteral("RDAP database updated")) {
            ++databaseRows;
            QCOMPARE(event->text(1), QStringLiteral("2026-08-11T03:19:33Z"));
        }
        if (event->text(0) == QStringLiteral("transfer")) {
            ++transferRows;
            QVERIFY(event->text(1).contains(QStringLiteral(".123499Z")));
        }
    }
    QCOMPARE(databaseRows, 1);
    QCOMPARE(transferRows, 1);
}

void ResultWidgetTest::showsResolverAgreementAndRawSource()
{
    ResultWidget widget;
    const QJsonArray messages{
        QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                    {QStringLiteral("type"), QStringLiteral("A")},
                    {QStringLiteral("class"), QStringLiteral("IN")},
                    {QStringLiteral("resolver"), QStringLiteral("system")},
                    {QStringLiteral("rcode"), QStringLiteral("NOERROR")},
                    {QStringLiteral("transport"), QStringLiteral("udp")}},
        QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                    {QStringLiteral("type"), QStringLiteral("A")},
                    {QStringLiteral("class"), QStringLiteral("IN")},
                    {QStringLiteral("resolver"), QStringLiteral("authoritative://192.0.2.53:53")},
                    {QStringLiteral("rcode"), QStringLiteral("NOERROR")},
                    {QStringLiteral("transport"), QStringLiteral("udp")}},
    };
    const QJsonObject report{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("dns.compare")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("mode"), QStringLiteral("compare")},
                                             {QStringLiteral("messages"), messages}}},
    };
    const QString raw = QStringLiteral("Domain Name: EXAMPLE.COM\n");
    const QJsonArray rawSources{QJsonObject{{QStringLiteral("protocol"), QStringLiteral("whois")},
                                            {QStringLiteral("endpoint"), QStringLiteral("whois.example")},
                                            {QStringLiteral("content"), raw}}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report},
                                     {QStringLiteral("raw_sources"), rawSources}});

    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    int compareIndex = -1;
    for (int index = 0; index < tabs->count(); ++index) {
        if (tabs->tabText(index) == QStringLiteral("Compare")) {
            compareIndex = index;
            break;
        }
    }
    QVERIFY(compareIndex >= 0);
    QVERIFY(tabs->isTabVisible(compareIndex));
    auto *comparison = qobject_cast<QTableWidget *>(tabs->widget(compareIndex));
    QVERIFY(comparison);
    QCOMPARE(comparison->rowCount(), 2);
    QCOMPARE(comparison->item(0, 2)->text(), QStringLiteral("Agrees"));
    QCOMPARE(comparison->item(1, 2)->text(), QStringLiteral("Agrees"));
    QVERIFY(widget.hasRawSource());
    QCOMPARE(widget.currentRawSource(), raw);
}

void ResultWidgetTest::tabsRememberReportsAndTokens()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    window.show();
    auto *engine = window.findChild<EngineClient *>();
    auto *tabs = window.findChild<QTabWidget *>("investigationTabs");
    auto *target = window.findChild<QLineEdit *>("targetEdit");
    QVERIFY(engine && tabs && target && target->completer());
    QTRY_VERIFY(engine->isReady());
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    const auto lookup = [&](const QString &host, const QString &token) {
        const int start = requests.size();
        target->setText(host);
        QTRY_COMPARE(requests.size(), start + 1);
        emit engine->responseReceived(requestId(requests, start), "parse", parsedTarget(host, "registrable_domain"));
        QTest::keyClick(target, Qt::Key_Return);
        QTRY_COMPARE(requests.size(), start + 2);
        finishRun(engine, requestId(requests, start + 1), {batchItem(host)}, token);
    };
    lookup("first.example", "one");
    lookup("second.example", "two");
    QCOMPARE(target->completer()->model()->rowCount(), 2);
    auto *first = tabs->currentWidget()->findChild<ResultWidget *>();
    QTest::keyClick(&window, Qt::Key_Left, Qt::AltModifier);
    QCOMPARE(first->currentTarget(), "first.example");
    QCOMPARE(target->text(), "first.example");
    QTest::keyClick(&window, Qt::Key_Right, Qt::AltModifier);
    QCOMPARE(first->currentTarget(), "second.example");
    QTest::keyClick(&window, Qt::Key_T, Qt::ControlModifier);
    QCOMPARE(tabs->count(), 2);
    QVERIFY(target->text().isEmpty());
    lookup("third.example", "three");
    tabs->setCurrentIndex(0);
    QCOMPARE(target->text(), "second.example");
    QTest::keyClick(&window, Qt::Key_Left, Qt::AltModifier);
    QTemporaryDir dir;
    selectExportPath(&window, "saveRedacted", dir.filePath("redacted.json"));
    QTRY_VERIFY(requests.size() >= 7);
    const auto params = requestParams(requests, 6);
    QCOMPARE(params["token"].toString(), "one");
    QVERIFY(params["privacy_redact"].toBool());
    window.activateWindow();
    QTRY_VERIFY(window.isActiveWindow());
    QTest::keyClick(&window, Qt::Key_W, Qt::ControlModifier);
    QCOMPARE(tabs->count(), 1);
    QCOMPARE(target->text(), "third.example");
    QTest::keyClick(&window, Qt::Key_W, Qt::ControlModifier);
    QCOMPARE(tabs->count(), 1);
    QVERIFY(target->text().isEmpty());
}

void ResultWidgetTest::backgroundTabReceivesRaw()
{
    const TestEngine fixture("workbench");
    MainWindow window;
    auto *engine = window.findChild<EngineClient *>();
    auto *tabs = window.findChild<QTabWidget *>("investigationTabs");
    QTRY_VERIFY(engine->isReady());
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    emit tabs->currentWidget()->findChild<ResultWidget *>()->pivotRequested("mail.example", "inspect");
    QCOMPARE(tabs->count(), 2);
    auto *result = tabs->currentWidget()->findChild<ResultWidget *>();
    tabs->setCurrentIndex(0);
    QTRY_COMPARE(requests.size(), 1);
    QCOMPARE(requestParams(requests, 0)["operation"].toString(), "inspect");
    auto item = batchItem("mail.example");
    item["raw_omitted"] = true;
    item["raw_available"] = true;
    finishRun(engine, requestId(requests, 0), {item}, "background");
    QTRY_COMPARE(requests.size(), 2);
    emit engine->responseReceived(requestId(requests, 1), "raw",
        QJsonObject{{"token", "background"}, {"raw_sources", QJsonArray{QJsonObject{{"content", "source"}}}}});
    QCOMPARE(result->currentRawSource(), "source");
    QVERIFY(!tabs->currentWidget()->findChild<ResultWidget *>()->hasRawSource());
    tabs->setCurrentIndex(1);
    QCOMPARE(window.findChild<QLineEdit *>("targetEdit")->text(), "mail.example");
}

void ResultWidgetTest::networkPolicyResetsAndIgnoresSavedOptIns()
{
    const TestEngine fixture("workbench");
    const QJsonObject options{{"refresh_bootstrap", true}, {"network_policy", QJsonObject{{"allow_private", true}}},
        {"investigation", QJsonObject{{"enrichments", QJsonArray{"ct", "otx", "rpki"}}}}};
    QSettings settings;
    settings.setValue("advanced/options", QJsonDocument(options).toJson());
    const auto restore = qScopeGuard([&] { settings.remove("advanced/options"); });
    MainWindow window;
    auto *advanced = window.findChild<AdvancedDialog *>();
    auto *banner = window.findChild<QWidget *>("networkPolicyBanner");
    auto *reset = window.findChild<QPushButton *>("resetNetworkPolicy");
    QVERIFY(advanced && banner && reset);
    QVERIFY(banner->isHidden());
    QVERIFY(!advanced->hasNonDefaultNetworkPolicy());
    QVERIFY(!advanced->options().contains("refresh_bootstrap"));
    QVERIFY(!advanced->options()["investigation"].toObject().contains("enrichments"));
    QTimer::singleShot(0, advanced, [&] {
        advanced->setOptions(options);
        const bool hidden = banner->isHidden();
        advanced->reject();
        QVERIFY(hidden);
    });
    QVERIFY(QMetaObject::invokeMethod(&window, "openAdvanced"));
    QVERIFY(banner->isHidden() && !advanced->hasNonDefaultNetworkPolicy());
    QTimer::singleShot(0, advanced, [&] {
        advanced->setOptions(options);
        advanced->accept();
    });
    QVERIFY(QMetaObject::invokeMethod(&window, "openAdvanced"));
    QVERIFY(!banner->isHidden());
    reset->click();
    QVERIFY(!advanced->hasNonDefaultNetworkPolicy());
    QVERIFY(banner->isHidden());
    QVERIFY(advanced->options()["investigation"].toObject().contains("enrichments"));
}

void ResultWidgetTest::paletteFiltersAndRuns()
{
    CommandPaletteDialog palette;
    int executed = 0;
    palette.addCommand("Lookup", [&] { executed = 1; });
    palette.addCommand("Recent · example.com", [&] { executed = 2; });
    QTimer::singleShot(0, &palette, [&] {
        auto *edit = palette.findChild<QLineEdit *>();
        auto *list = palette.findChild<QListWidget *>();
        edit->setText("AMPLe.");
        const bool filtered = list->item(0)->isHidden() && !list->item(1)->isHidden();
        QTest::keyClick(edit, Qt::Key_Return);
        QVERIFY(filtered);
    });
    palette.run();
    QCOMPARE(executed, 2);
}

void ResultWidgetTest::schemaSixAndFindingEvidence()
{
    ResultWidget widget;
    const auto report = QJsonDocument::fromJson(R"({
        "schema_version":6,
        "registration":{"object":{"registrar_iana_id":"6789","redactions":[{"name":"contact hidden"}],
          "secure_dns":{"ds_data":[{"digest":"abc123"}]},
          "entities":[{"handle":"REG","entities":[{"roles":["abuse"],"email":"abuse@example.org"}]}]}},
        "dns":{"consensus_split":true,"consensus_groups":[{"resolvers":["local"],"answers":["a.example"]}]},
        "diagnosis":{"policies":{"mta_sts":["STSv1"]},"null_mx":true,"spf":{"lookups":11},"dmarc":{"p":"reject"},
          "tlsa":[{"matched":true}],"remote_probes":[{"location":"Paris"}],
          "tls":[{"subject":"CN=test","issuer":"Issuer CA","not_after":"2031","ocsp_stapled":false,
                  "sct_count":0,"error":"bad chain","dns_names":["san.example"]}],
          "http":[{"hsts_max_age":123,"http3":true}]},
        "investigation":{"security_txt":{"contact":["mailto:security@example.org"]},
          "related":[{"hostname":"alt.example","source":"ct","provider":"ct"}],
          "networks":[{"address":"192.0.2.1","fcrdns":"confirmed","cloud_service":"edge","cloud_region":"west",
                       "cloud_prefix":"192.0.2.0/24","origin_asn":"AS64500","rpki_status":"valid"}]},
        "findings":[{"id":"web.tls","title":"Certificate","evidence":{"reason":"untrusted"}}]
    })").object();
    QVERIFY(!report.isEmpty());
    widget.setReportItem({{"input", "example.org"}, {"report", report}});
    const auto contains = [&widget](const char *name, const QStringList &texts) {
        auto *table = widget.findChild<QTableWidget *>(name);
        QVERIFY(table);
        for (const auto &text : texts)
            QVERIFY2(!table->findItems(text, Qt::MatchContains).isEmpty(), qPrintable(text));
    };
    auto *tree = widget.findChild<QTreeWidget *>("overviewTree");
    for (const auto &text : {"6789", "abc123", "contact hidden"})
        QVERIFY(!tree->findItems(text, Qt::MatchContains | Qt::MatchRecursive, 1).isEmpty());
    contains("contactsTable", {"abuse@example.org"});
    contains("compareTable", {"Split", "a.example"});
    contains("servicesTable", {"SPF", "DMARC", "STSv1", "Null MX", "TLSA", "Paris", "CN=test", "Issuer CA",
                               "2031", "OCSP", "SCT", "bad chain", "san.example", "HSTS", "Alt-Svc"});
    contains("stackEvidenceTable", {"FCrDNS", "confirmed", "edge", "west", "192.0.2.0/24", "AS64500", "valid"});
    QCOMPARE(widget.findChild<QTableWidget *>("relatedTable")->item(0, 6)->text(), "ct");
    auto *research = widget.findChild<QTreeWidget *>("researchTree");
    QVERIFY(!research->findItems("mailto:security", Qt::MatchContains | Qt::MatchRecursive, 1).isEmpty());
    auto *findings = widget.findChild<QTableWidget *>("findingsTable");
    emit findings->cellActivated(0, 1);
    QCOMPARE(widget.findChild<QTabWidget *>()->currentWidget()->objectName(), "servicesTable");
    auto *evidence = widget.findChild<QPlainTextEdit *>("findingEvidence");
    QVERIFY(!evidence->isHidden() && evidence->toPlainText().contains("untrusted"));
}

void ResultWidgetTest::dnsMetadataAndDelegation()
{
    ResultWidget widget;
    auto dns = QJsonDocument::fromJson(R"({
        "inventory":{"records":[{"name":"example.org","type":"A","value":"192.0.2.1","ttl":300},
                                {"name":"example.org","type":"NS","value":"ns.example.org.","ttl":600}]},
        "dnssec_hygiene":{"weak_algorithms":["RSASHA1"],"max_nsec3_iterations":42,
            "findings":[{"id":"dnssec.weak_algorithm","title":"Weak DNSSEC algorithm"}]},
        "delegation_health":{"zone":"example.org","child_ns":["ns.example.org"],"lame_servers":["bad.example.org"],
            "addresses":{"ns.example.org":["192.0.2.1"]},"ipv6_available":false,
            "findings":[{"id":"delegation.lame","title":"Lame server"}]}
    })").object();
    widget.setReportItem({{"report", QJsonObject{{"dns", dns}}}});
    QCOMPARE(widget.dnsRowCount(), 2);
    auto *records = widget.findChild<QTableWidget *>("dnsTable");
    for (int row = 0; row < records->rowCount(); ++row) {
        QVERIFY(records->item(row, 2));
        const auto type = records->item(row, 0)->text();
        QCOMPARE(records->item(row, 2)->text().toInt(), type == "A" ? 300 : 600);
    }
    auto *tree = widget.findChild<QTreeWidget *>("overviewTree");
    const auto matches = Qt::MatchExactly | Qt::MatchRecursive;
    QCOMPARE(tree->findItems("DNSSEC hygiene", matches).size(), 1);
    QCOMPARE(tree->findItems("RSASHA1", matches, 1).size(), 1);
    QVERIFY(tree->findItems("Findings", matches).isEmpty());
    auto *delegation = widget.findChild<QTableWidget *>("delegationTable");
    QCOMPARE(delegation->rowCount(), 1);
    QCOMPARE(delegation->item(0, 1)->text(), "example.org");
    QCOMPARE(delegation->item(0, 2)->text(), "bad.example.org");
    QCOMPARE(delegation->item(0, 3)->text(), "IPv6 available = false");
    QCOMPARE(delegation->item(0, 4)->text(), "ns.example.org");
    QVERIFY(delegation->item(0, 5)->text().contains("192.0.2.1"));
    auto *findings = widget.findChild<QTableWidget *>("findingsTable");
    QCOMPARE(findings->rowCount(), 2);
    auto *tabs = widget.findChild<QTabWidget *>();
    for (int row = 0; row < findings->rowCount(); ++row) {
        tabs->setCurrentWidget(findings);
        emit findings->cellClicked(row, 1);
        const bool lame = findings->item(row, 1)->text() == "Lame server";
        QCOMPARE(tabs->currentWidget()->objectName(), lame ? "delegationTable" : "overviewTree");
    }
    dns.remove("inventory");
    widget.setReportItem({{"report", QJsonObject{{"dns", dns}}}});
    QCOMPARE(widget.dnsRowCount(), 0);
    QVERIFY(!tabs->isTabVisible(tabs->indexOf(records)));
}

void ResultWidgetTest::pivotsFromRecords_data()
{
    QTest::addColumn<QString>("type");
    QTest::addColumn<QString>("value");
    QTest::addColumn<QString>("target");
    QTest::newRow("ipv4") << QString("A") << QString("192.0.2.4") << QString("192.0.2.4");
    QTest::newRow("ipv6") << QString("AAAA") << QString("2001:db8::4") << QString("2001:db8::4");
    QTest::newRow("mx") << QString("MX") << QString("10 mail.example.") << QString("mail.example");
    QTest::newRow("ns") << QString("NS") << QString("ns.example.") << QString("ns.example");
    QTest::newRow("include") << QString("TXT") << QString("v=spf1 include:_spf.example -all") << QString("_spf.example");
    QTest::newRow("ipv4-prefix") << QString("TXT") << QString("ip4:192.0.2.0/24") << QString("192.0.2.0");
    QTest::newRow("ipv6-prefix") << QString("TXT") << QString("ip6:2001:db8::/32") << QString("2001:db8::");
    QTest::newRow("redirect") << QString("TXT") << QString("redirect=policy.example") << QString("policy.example");
    QTest::newRow("mailto") << QString("TXT") << QString("mailto:abuse@example.org") << QString("example.org");
    QTest::newRow("port") << QString("TXT") << QString("dns.example:853") << QString("dns.example");
    QTest::newRow("bad-port") << QString("TXT") << QString("dns.example:bad dns.example:123456") << QString();
    QTest::newRow("non-domains") << QString("TXT") << QString("security.txt e.g. v1.2.3 host.a_b web.tls dns.inventory") << QString();
}

void ResultWidgetTest::pivotsFromRecords()
{
    QFETCH(QString, type);
    QFETCH(QString, value);
    QFETCH(QString, target);
    ResultWidget widget;
    widget.resize(850, 440);
    widget.show();
    QSignalSpy pivots(&widget, &ResultWidget::pivotRequested);
    const QJsonObject record{{"name", "example.org"}, {"type", type}, {"value", value}};
    const QJsonObject dns{{"inventory", QJsonObject{{"records", QJsonArray{record}}}}};
    widget.setReportItem({{"input", "example.org"}, {"report", QJsonObject{{"dns", dns}}}});
    auto *table = widget.findChild<QTableWidget *>("dnsTable");
    QCoreApplication::processEvents();
    emit table->customContextMenuRequested(table->visualItemRect(table->item(0, 3)).center());
    auto *menu = widget.findChild<QMenu *>();
    QVERIFY(menu);
    if (target.isEmpty()) {
        QCOMPARE(menu->actions().size(), 1);
        QCOMPARE(menu->actions().first()->text(), "Copy");
        menu->close();
        return;
    }
    for (auto *action : menu->actions()) {
        if (action->text().endsWith("in New Tab"))
            action->trigger();
    }
    menu->close();
    QCOMPARE(pivots.size(), 5);
    for (const auto &args : pivots)
        QCOMPARE(args.first().toString(), target);
    QCOMPARE(pivots.last().last().toString(), "dns.query");
}

void ResultWidgetTest::pivotsFromReportCells_data()
{
    QTest::addColumn<QString>("name");
    QTest::addColumn<int>("column");
    QTest::addColumn<QString>("target");
    QTest::newRow("asn") << QString("relatedTable") << 7 << QString("AS64500");
    QTest::newRow("handle") << QString("contactsTable") << 2 << QString("REG-123");
    QTest::newRow("san") << QString("servicesTable") << 3 << QString("san.example");
}

void ResultWidgetTest::pivotsFromReportCells()
{
    QFETCH(QString, name);
    QFETCH(int, column);
    QFETCH(QString, target);
    ResultWidget widget;
    widget.resize(950, 440);
    const auto report = QJsonDocument::fromJson(R"({
        "registration":{"object":{"entities":[{"handle":"REG-123"}]}},
        "diagnosis":{"tls":[{"dns_names":["*.san.example"]}]},
        "investigation":{"related":[{"hostname":"related.example","asn":"64500"}]}
    })").object();
    widget.setReportItem({{"report", report}});
    auto *table = widget.findChild<QTableWidget *>(name);
    QVERIFY(table && table->item(0, column));
    widget.findChild<QTabWidget *>()->setCurrentWidget(table);
    widget.show();
    QCoreApplication::processEvents();
    QSignalSpy pivots(&widget, &ResultWidget::pivotRequested);
    emit table->customContextMenuRequested(table->visualItemRect(table->item(0, column)).center());
    auto *menu = widget.findChild<QMenu *>();
    QVERIFY(menu);
    for (auto *action : menu->actions()) {
        if (action->text() == "Lookup in New Tab")
            action->trigger();
    }
    menu->close();
    QCOMPARE(pivots.size(), 1);
    QCOMPARE(pivots.first().first().toString(), target);
    QCOMPARE(pivots.first().last().toString(), "registration");
}

void ResultWidgetTest::groupedPivotsAreBounded()
{
    ResultWidget widget;
    widget.resize(900, 550);
    QStringList terms{"v=spf1", "a:host.example", "mx:mail.example", "include:HOST.example"};
    for (int i = 0; i < 15; ++i)
        terms << QString("ip4:192.0.2.%1").arg(i);
    const QJsonObject record{{"name", "example.org"}, {"type", "TXT"}, {"value", terms.join(' ')}};
    const QJsonObject dns{{"inventory", QJsonObject{{"records", QJsonArray{record}}}}};
    widget.setReportItem({{"report", QJsonObject{{"dns", dns}}}});
    widget.show();
    QCoreApplication::processEvents();
    auto *table = widget.findChild<QTableWidget *>("dnsTable");
    emit table->customContextMenuRequested(table->visualItemRect(table->item(0, 3)).center());
    auto *menu = widget.findChild<QMenu *>();
    QVERIFY(menu && !menu->actions().isEmpty());
    auto *group = menu->actions().first()->menu();
    QVERIFY(group);
    QCOMPARE(group->title(), "Pivot…");
    QCOMPARE(group->actions().size(), 12);
    QCOMPARE(group->actions().at(0)->text(), "host.example");
    QCOMPARE(group->actions().at(1)->text(), "mail.example");
    QCOMPARE(group->actions().at(2)->text(), "192.0.2.0");
    QSignalSpy pivots(&widget, &ResultWidget::pivotRequested);
    group->actions().at(1)->menu()->actions().first()->trigger();
    menu->close();
    QCOMPARE(pivots.size(), 1);
    QCOMPARE(pivots.first().first().toString(), "mail.example");
}

void ResultWidgetTest::compareHighlightsDifferences()
{
    const auto item = [](const QString &registrar) {
        const QJsonObject object{{"registrar", registrar}, {"dnssec", "signed"},
                                 {"nameservers", QJsonArray{registrar == "Alpha" ? "NS.Example." : "ns.example"}}};
        const QJsonObject report{{"registration", QJsonObject{{"object", object}}}};
        return QJsonObject{{"input", "example.org"}, {"report", report}};
    };
    CompareDialog dialog({item("Alpha"), item("Beta"), item("Alpha")});
    auto *table = dialog.findChild<QTableWidget *>("sideBySideTable");
    QVERIFY(table);
    QCOMPARE(table->rowCount(), 9);
    QVERIFY(table->item(0, 1)->text().contains("Alpha"));
    QVERIFY(table->item(0, 2)->text().contains("Beta"));
    QVERIFY(table->item(0, 1)->background().style() != Qt::NoBrush);
    QCOMPARE(table->item(2, 1)->background().style(), Qt::NoBrush);
    QCOMPARE(table->item(3, 1)->text(), "ns.example");
    QCOMPARE(table->item(3, 1)->background().style(), Qt::NoBrush);
    dialog.findChildren<QComboBox *>().last()->setCurrentIndex(2);
    QCOMPARE(table->item(0, 1)->background().style(), Qt::NoBrush);
}

void ResultWidgetTest::snapshotAuditRequestsAndRenders()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    SnapshotAuditDialog dialog(&engine, "active");
    const auto reply = [&](int index, const QString &method, const QJsonObject &payload) {
        QTRY_COMPARE(requests.size(), index + 1);
        QCOMPARE(requests.at(index).first().toJsonObject()["method"].toString(), method);
        emit engine.responseReceived(requestId(requests, index), method, payload);
    };
    const QJsonObject list{{"snapshots", QJsonArray{QJsonObject{{"id", "new"}}, QJsonObject{{"id", "old"}}}}};
    reply(0, "snapshot.list", list);
    QList<QPushButton *> selectionActions;
    const QStringList names{"Show", "Export…", "Remove…"};
    for (auto *button : dialog.findChildren<QPushButton *>()) {
        if (names.contains(button->text())) {
            QVERIFY(button->isEnabled());
            selectionActions.append(button);
        }
    }
    QCOMPARE(selectionActions.size(), 3);
    dialog.findChild<QLineEdit *>()->setText("Baseline");
    QVERIFY(QMetaObject::invokeMethod(&dialog, "saveSnapshot"));
    reply(1, "snapshot.save", {{"id", "new"}});
    QCOMPARE(requestParams(requests, 1)["token"].toString(), "active");
    QCOMPARE(requestParams(requests, 1)["label"].toString(), "Baseline");
    reply(2, "snapshot.list", list);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "showSnapshot"));
    const QJsonObject report{{"subject", QJsonObject{{"canonical", "example.org"}}}};
    reply(3, "snapshot.show", {{"batch", QJsonObject{{"reports", QJsonArray{report}}}}});
    QCOMPARE(requestParams(requests, 3)["reference"].toString(), "new");
    QCOMPARE(dialog.findChild<ResultWidget *>()->currentTarget(), "example.org");
    QSignalSpy pivots(&dialog, &SnapshotAuditDialog::pivotRequested);
    emit dialog.findChild<ResultWidget *>()->investigateRequested("related.example");
    QCOMPARE(pivots.size(), 1);
    QCOMPARE(pivots.first().first().toString(), "related.example");
    QCOMPARE(pivots.first().last().toString(), "investigate");
    QVERIFY(QMetaObject::invokeMethod(&dialog, "runDiff"));
    const QJsonObject change{{"path", "dns"}, {"kind", "modified"}, {"before", QJsonArray{"a"}}, {"after", QJsonArray{"b"}}};
    reply(4, "diff.run", {{"changes", QJsonArray{change}}});
    QCOMPARE(requestParams(requests, 4)["before"].toString(), "old");
    QCOMPARE(requestParams(requests, 4)["after"].toString(), "new");
    QCOMPARE(dialog.findChild<QTableWidget *>("diffTable")->item(0, 3)->text(), "b");
    auto *allow = dialog.findChild<QCheckBox *>("allowCustomEndpoints");
    QVERIFY(!allow->isEnabled() && !allow->isChecked());
    dialog.findChild<QCheckBox *>("diffLive")->click();
    allow->click();
    QVERIFY(QMetaObject::invokeMethod(&dialog, "runDiff"));
    reply(5, "diff.run", {});
    QVERIFY(requestParams(requests, 5)["live"].toBool());
    QVERIFY(requestParams(requests, 5)["allow_custom_endpoints"].toBool());
    QVERIFY(!requestParams(requests, 5).contains("after"));
    dialog.findChild<QComboBox *>("scrutiny")->setCurrentText("strict");
    dialog.findChild<QComboBox *>("checkAgainst")->setCurrentIndex(2);
    dialog.findChild<QPlainTextEdit *>("policyYaml")->setPlainText("name: demo");
    QVERIFY(QMetaObject::invokeMethod(&dialog, "runCheck"));
    reply(6, "check.run", {{"results", QJsonArray{QJsonObject{{"rule_id", "tls"}, {"status", "failed"}}}}});
    const auto check = requestParams(requests, 6);
    QCOMPARE(check["token"].toString(), "active");
    QCOMPARE(check["against"].toString(), "old");
    QCOMPARE(check["policy_yaml"].toString(), "name: demo");
    QCOMPARE(check["scrutiny"].toString(), "strict");
    QCOMPARE(dialog.findChild<QTableWidget *>("policyTable")->item(0, 2)->text(), "failed");
    dialog.findChild<QComboBox *>("checkSource")->setCurrentIndex(1);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "runCheck"));
    reply(7, "check.run", {});
    QCOMPARE(requestParams(requests, 7)["snapshot"].toString(), "new");
    QVERIFY(!requestParams(requests, 7).contains("token"));
    QTemporaryDir dir;
    const auto path = dir.filePath("snapshot.json");
    selectExportPath(&dialog, "exportSnapshot", path);
    reply(8, "snapshot.export", {{"content", "{}"}});
    QCOMPARE(QFileInfo(path).size(), 2);
    selectExportPath(&dialog, "importSnapshot", path);
    reply(9, "snapshot.import", {});
    QCOMPARE(requestParams(requests, 9)["path"].toString(), path);
    reply(10, "snapshot.list", list);
    QTimer::singleShot(0, &dialog, [&dialog] {
        dialog.findChild<QComboBox *>("snapshotSelector")->setCurrentIndex(1);
        if (auto *box = dialog.findChild<QMessageBox *>())
            box->button(QMessageBox::Yes)->click();
    });
    QVERIFY(QMetaObject::invokeMethod(&dialog, "removeSnapshot"));
    reply(11, "snapshot.remove", {{"removed", true}});
    QCOMPARE(requestParams(requests, 11)["reference"].toString(), "new");
    reply(12, "snapshot.list", {});
    for (auto *button : selectionActions)
        QVERIFY(!button->isEnabled());
}

int main(int argc, char **argv)
{
    const QByteArray mode = qgetenv("WHODIS_TEST_ENGINE_MODE");
    if (!mode.isEmpty())
        return runTestEngine(mode);
    QApplication app(argc, argv);
    app.setOrganizationName(QStringLiteral("Cyberbrand"));
    app.setApplicationName(QStringLiteral("WhodisGuiTests"));
    QTemporaryDir settingsDir;
    if (!settingsDir.isValid()) {
        qCritical() << "Could not create temporary settings directory:" << settingsDir.errorString();
        return 1;
    }
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    ResultWidgetTest tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "ResultWidgetTest.moc"
