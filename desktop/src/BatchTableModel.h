#pragma once

#include <QAbstractTableModel>
#include <QJsonObject>
#include <QSortFilterProxyModel>
#include <QVector>

class BatchTableModel final : public QAbstractTableModel
{
    Q_OBJECT

public:
    enum Column {
        TargetColumn = 0,
        StateColumn,
        ExpirationColumn,
        RegistrarColumn,
        DnsRecordsColumn,
        StackColumn,
        ProtocolColumn,
        ErrorColumn,
        ColumnCount
    };

    enum DataRole {
        ItemIndexRole = Qt::UserRole + 1,
        StatusCategoryRole
    };

    enum StatusCategory {
        PendingStatus = 0,
        OkStatus,
        PartialStatus,
        ErrorStatus
    };

    explicit BatchTableModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = {}) const override;
    int columnCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;

    void setTargets(const QStringList &targets);
    void setItems(const QVector<QJsonObject> &items);
    void setItem(int index, const QJsonObject &item);
    QJsonObject item(int index) const;
    QVector<QJsonObject> items() const;
    void markPending(int index, const QString &state);
    void settlePending(bool canceled, const QString &error);

    static bool hasPopulatedResults(const QJsonObject &report);
    static bool needsRawFetch(const QJsonObject &item);

private:
    struct Row {
        QJsonObject item;
        QString target;
        QString state;
        QString expiration;
        QString registrar;
        QVariant dnsRecordCount;
        QString dnsRecordTypes;
        QString summary;
        QString protocol;
        QString error;
        QString stateOverride;
        QString terminalError;
        StatusCategory statusCategory = PendingStatus;
        bool pending = false;
    };

    void recompute(Row &row) const;
    QVector<Row> m_rows;
};

class BatchFilterProxyModel final : public QSortFilterProxyModel
{
    Q_OBJECT

public:
    explicit BatchFilterProxyModel(QObject *parent = nullptr);

    void setSearchText(const QString &text);
    void setStatusFilter(int category);

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;
    bool lessThan(const QModelIndex &left, const QModelIndex &right) const override;

private:
    QString m_searchText;
    int m_statusFilter = -1;
};
