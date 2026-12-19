#pragma once

#include <QElapsedTimer>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include <QVector>

class EngineClient final : public QObject
{
    Q_OBJECT

public:
    explicit EngineClient(QObject *parent = nullptr);
    ~EngineClient() override;

    void start();
    bool isReady() const;
    int protocolVersion() const;
    QString request(const QString &method, const QJsonObject &params = {});
    QString requestDataStatus();
    QString requestDataRefresh(const QStringList &providers, const QJsonObject &networkPolicy);
    QString requestDataImport(const QString &path, const QString &provider);
    QString requestSnapshotList();
    QString requestSnapshotSave(const QString &token, const QString &label);
    QString requestSnapshotShow(const QString &reference);
    QString requestSnapshotRemove(const QString &reference);
    QString requestDiff(const QJsonObject &params);
    QString requestCheck(const QJsonObject &params);
    void cancel(const QString &requestId);

signals:
    void engineReady(const QString &version, int protocolVersion, const QJsonArray &investigationLinkProviders);
    void engineUnavailable(const QString &message);
    void responseReceived(const QString &requestId, const QString &method, const QJsonValue &result);
    void requestFailed(const QString &requestId, const QString &method, const QString &message);
    void progressReceived(const QJsonObject &progress);
    void itemReceived(const QJsonObject &notification);

private slots:
    void readOutput();
    void readError();
    void processFinished(int exitCode, QProcess::ExitStatus status);

private:
    QString locateEngine() const;
    bool recordAutomaticRestart();
    void pruneRestartHistory();
    void processLine(const QByteArray &line);
    void stopEngine(const QString &message);

    QProcess m_process;
    QTimer m_helloTimer;
    QByteArray m_outputBuffer;
    QHash<QString, QString> m_methods;
    QElapsedTimer m_restartClock;
    QVector<qint64> m_restartTimestampsMs;
    quint64 m_nextId = 0;
    int m_protocolVersion = 0;
    bool m_ready = false;
    bool m_stopping = false;
};
