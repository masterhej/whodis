#pragma once

#include <QHash>
#include <QJsonObject>
#include <QMainWindow>
#include <QPointer>
#include <QVector>

#include <functional>

class BatchFilterProxyModel;
class BatchTableModel;
class EngineClient;
class QCheckBox;
class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTableView;
class ResultWidget;

class BatchWindow final : public QMainWindow
{
    Q_OBJECT

public:
    explicit BatchWindow(EngineClient *engine, std::function<QJsonObject()> currentOptions = {},
                         QWidget *parent = nullptr);

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void importTargets();
    void startLookup();
    void cancelLookup();
    void retryFailed();
    void exportResults();
    void handleResponse(const QString &id, const QString &method, const QJsonValue &result);
    void handleFailure(const QString &id, const QString &method, const QString &message);
    void handleProgress(const QJsonObject &progress);
    void handleItem(const QJsonObject &notification);
    void showSelectedResult();

private:
    QStringList targetsFromEditor() const;
    QJsonObject lookupOptions() const;
    void beginLookup(const QStringList &targets);
    void beginRetry(const QStringList &targets, const QVector<int> &indexes);
    void updateRow(int index, const QJsonObject &item);
    int selectedItemIndex() const;
    void selectItemIndex(int index);
    void requestRawIfNeeded(int index);
    void finishLookup(bool canceled, const QString &error = {});
    void setBusy(bool busy);
    void showExportError(const QString &message);

    struct PendingRawRequest {
        QString token;
        int index = -1;
    };

    QPointer<EngineClient> m_engine;
    QPlainTextEdit *m_targets;
    QComboBox *m_mode;
    QSpinBox *m_workers;
    QPushButton *m_start;
    QPushButton *m_cancel;
    QPushButton *m_retry;
    QPushButton *m_export;
    QLineEdit *m_search;
    QComboBox *m_statusFilter;
    QCheckBox *m_privacyRedact;
    QProgressBar *m_progress;
    BatchTableModel *m_model;
    BatchFilterProxyModel *m_proxy;
    QTableView *m_table;
    ResultWidget *m_result;
    QString m_activeRequest;
    QString m_token;
    QVector<int> m_activeReplaceIndexes;
    QHash<QString, QString> m_pendingExports;
    QHash<QString, PendingRawRequest> m_pendingRawRequests;
    QString m_resultMode;
    std::function<QJsonObject()> m_currentOptions;
    bool m_cancelRequested = false;
};
