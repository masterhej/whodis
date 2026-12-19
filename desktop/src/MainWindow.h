#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QMainWindow>

class QAction;
class AdvancedDialog;
class EngineClient;
class HelpDialog;
class QLineEdit;
class QTabWidget;
class QCheckBox;
class QComboBox;
class QStringListModel;
class QProgressBar;
class QPushButton;
class QTimer;
class ResultWidget;

class MainWindow final : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void scheduleValidation();
    void validateTarget();
    void runLookup();
    void runDNSScan();
    void runDNSQuery();
    void runDNSCompare();
    void runDNSTrace();
    void runDiagnose();
    void runInvestigate();
    void runAXFR();
    void cancelLookup();
    void openBatch();
    void openAdvanced();
    void openHelp();
    void copyFullResult();
    void copySelection();
    void saveCurrent();
    void saveRedacted();
    void newTab();
    void closeTab(int index);
    void openPalette();
    void openAudit();
    void compareTabs();
    void handleResponse(const QString &id, const QString &method, const QJsonValue &result);
    void handleFailure(const QString &id, const QString &method, const QString &message);
    void handleProgress(const QJsonObject &progress);

private:
    struct Tab;
    Tab *tabAt(int index) const;
    void activateTab(int index);
    void navigate(int delta);
    void pivot(const QString &target, const QString &operation);
    void finishRun(Tab *tab, const QJsonObject &lookup);
    void finishRaw(Tab *tab, const QString &id, const QJsonObject &payload);
    void saveResult(bool redact);
    QWidget *createDNSBar();
    QWidget *createWarning();
    void setDNSTypes(bool ip);
    bool applyDNSOptions(QJsonObject &dns);
    void startOperation(const QString &operation, const QString &relatedTarget = {});
    void setBusy(bool busy);
    void updateActionState();
    void showSaveError(const QString &message);

    EngineClient *m_engine;
    AdvancedDialog *m_advanced;
    HelpDialog *m_help;
    QLineEdit *m_target;
    QPushButton *m_lookup;
    QPushButton *m_scan;
    QPushButton *m_dns;
    QPushButton *m_diagnose;
    QPushButton *m_investigate;
    QPushButton *m_batch;
    QPushButton *m_cancel;
    QProgressBar *m_progress;
    Tab *m_current = nullptr;
    QTabWidget *m_tabs;
    QStringListModel *m_recent;
    QJsonArray m_linkProviders;
    QAction *m_back;
    QAction *m_forward;
    QAction *m_redact;
    QAction *m_audit;
    QAction *m_sideBySide;
    QWidget *m_dnsBar;
    QList<QPushButton *> m_chips;
    QLineEdit *m_customTypes;
    QComboBox *m_resolver;
    QCheckBox *m_dnssec;
    QPushButton *m_runDNS;
    QTimer *m_validationTimer;
    QAction *m_saveAction;
    QAction *m_copyResultAction;
    QAction *m_copySelectionAction;
    QAction *m_axfrAction;
    QAction *m_compareAction;
    QAction *m_traceAction;
    QString m_parseRequest;
    QString m_parseInput;
    QHash<QString, QString> m_pendingExports;
    QString m_validKind;
};
