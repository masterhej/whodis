#pragma once

#include <QDialog>
#include <QJsonObject>

class EngineClient;
class ResultWidget;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTableWidget;
class QTabWidget;

class SnapshotAuditDialog final : public QDialog
{
    Q_OBJECT
public:
    SnapshotAuditDialog(EngineClient *engine, const QString &token, QWidget *parent = nullptr);

signals:
    void pivotRequested(const QString &target, const QString &operation);

private slots:
    void refresh();
    void saveSnapshot();
    void showSnapshot();
    void exportSnapshot();
    void importSnapshot();
    void removeSnapshot();
    void runDiff();
    void runCheck();

private:
    void buildSnapshots();
    void buildDiff();
    void buildCheck();
    void loadPolicy();
    void begin(const QString &id);
    void complete(const QString &id, const QString &method, const QJsonValue &value);
    void populateList(const QJsonArray &snapshots);
    void populateReports(const QJsonArray &reports);
    void displayDiff(const QJsonObject &payload);
    void displayCheck(const QJsonObject &payload);

    EngineClient *m_engine;
    QString m_token, m_request, m_exportPath;
    QTabWidget *m_tabs;
    QLabel *m_status;
    QLineEdit *m_label;
    QComboBox *m_snapshot;
    QComboBox *m_reports;
    ResultWidget *m_result;
    QComboBox *m_before;
    QComboBox *m_after;
    QCheckBox *m_live;
    QCheckBox *m_allow;
    QTableWidget *m_diff;
    QComboBox *m_source;
    QComboBox *m_against;
    QComboBox *m_scrutiny;
    QPlainTextEdit *m_policy;
    QTableWidget *m_checks;
};
