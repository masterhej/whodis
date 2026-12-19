#include "BatchTableModel.h"

#include <QHash>
#include <QJsonArray>
#include <QStringList>

#include <initializer_list>

namespace {

QString eventDate(const QJsonObject &result, const QStringList &actions)
{
    const QJsonArray events = result.value(QStringLiteral("object")).toObject().value(QStringLiteral("events")).toArray();
    for (const QJsonValue &value : events) {
        const QJsonObject event = value.toObject();
        if (actions.contains(event.value(QStringLiteral("action")).toString(), Qt::CaseInsensitive))
            return event.value(QStringLiteral("date")).toString();
    }
    return {};
}

QString dnsRecordTypes(const QJsonArray &records)
{
    QStringList types;
    for (const QJsonValue &value : records) {
        const QString type = value.toObject().value(QStringLiteral("type")).toString().toUpper();
        if (!type.isEmpty() && !types.contains(type))
            types.append(type);
    }
    types.sort(Qt::CaseInsensitive);
    return types.join(QStringLiteral(", "));
}

QJsonArray dnsOperationRecords(const QJsonObject &dns)
{
    QJsonArray records;
    QHash<QString, int> indexes;
    const auto append = [&records, &indexes](const QJsonArray &values) {
        for (const QJsonValue &value : values) {
            const QJsonObject record = value.toObject();
            QString name = record.value(QStringLiteral("name")).toString().trimmed().toLower();
            while (name.endsWith(QLatin1Char('.')))
                name.chop(1);
            const QString key = name + QLatin1Char('\0')
                + record.value(QStringLiteral("type")).toString().trimmed().toUpper() + QLatin1Char('\0')
                + record.value(QStringLiteral("value")).toString();
            const auto existing = indexes.constFind(key);
            if (existing != indexes.cend()) {
                const int index = existing.value();
                if (record.value(QStringLiteral("ttl")).toInt() > records.at(index).toObject().value(QStringLiteral("ttl")).toInt())
                    records.replace(index, record);
                continue;
            }
            indexes.insert(key, records.size());
            records.append(record);
        }
    };
    append(dns.value(QStringLiteral("inventory")).toObject().value(QStringLiteral("records")).toArray());
    append(dns.value(QStringLiteral("transfer")).toObject().value(QStringLiteral("records")).toArray());
    for (const QJsonValue &messageValue : dns.value(QStringLiteral("messages")).toArray()) {
        const QJsonObject message = messageValue.toObject();
        append(message.value(QStringLiteral("answer")).toArray());
        append(message.value(QStringLiteral("authority")).toArray());
        append(message.value(QStringLiteral("additional")).toArray());
    }
    for (const QJsonValue &remoteValue : dns.value(QStringLiteral("remote")).toArray())
        append(remoteValue.toObject().value(QStringLiteral("answers")).toArray());
    return records;
}

bool hasNonEmptyStringField(const QJsonObject &object, std::initializer_list<QLatin1String> keys)
{
    for (const QLatin1String key : keys) {
        if (!object.value(key).toString().trimmed().isEmpty())
            return true;
    }
    return false;
}

bool hasNonEmptyArrayField(const QJsonObject &object, std::initializer_list<QLatin1String> keys)
{
    for (const QLatin1String key : keys) {
        if (!object.value(key).toArray().isEmpty())
            return true;
    }
    return false;
}

bool hasPopulatedRegistration(const QJsonObject &registration)
{
    if (registration.isEmpty())
        return false;
    if (!registration.value(QStringLiteral("sources")).toArray().isEmpty())
        return true;
    const QJsonObject route = registration.value(QStringLiteral("route")).toObject();
    if (hasNonEmptyStringField(route, {QLatin1String("protocol"), QLatin1String("endpoint")}))
        return true;
    const QJsonObject object = registration.value(QStringLiteral("object")).toObject();
    return hasNonEmptyStringField(object, {
               QLatin1String("name"), QLatin1String("handle"), QLatin1String("registrar"),
               QLatin1String("registry"), QLatin1String("asn"), QLatin1String("asn_name"),
               QLatin1String("start_address"), QLatin1String("end_address"), QLatin1String("country"),
           })
        || hasNonEmptyArrayField(object, {
               QLatin1String("events"), QLatin1String("nameservers"), QLatin1String("entities"),
               QLatin1String("status"), QLatin1String("cidr"), QLatin1String("notices"),
           })
        || !object.value(QStringLiteral("extras")).toObject().isEmpty();
}

bool hasPopulatedDNS(const QJsonObject &dns)
{
    if (dns.isEmpty())
        return false;
    if (!dnsOperationRecords(dns).isEmpty() || !dns.value(QStringLiteral("differences")).toArray().isEmpty())
        return true;
    if (!dns.value(QStringLiteral("inventory")).toObject().value(QStringLiteral("nameservers")).toArray().isEmpty()
        || !dns.value(QStringLiteral("transfer")).toObject().value(QStringLiteral("nameservers")).toArray().isEmpty())
        return true;
    for (const QJsonValue &messageValue : dns.value(QStringLiteral("messages")).toArray()) {
        const QJsonObject message = messageValue.toObject();
        if (message.value(QStringLiteral("error")).toString().trimmed().isEmpty()
            && !message.value(QStringLiteral("rcode")).toString().trimmed().isEmpty())
            return true;
    }
    for (const QJsonValue &hopValue : dns.value(QStringLiteral("trace")).toArray()) {
        const QJsonObject hop = hopValue.toObject();
        if (hasNonEmptyArrayField(hop, {QLatin1String("nameservers"), QLatin1String("addresses")})
            || (hop.value(QStringLiteral("error")).toString().trimmed().isEmpty()
                && hasNonEmptyStringField(hop, {QLatin1String("rcode"), QLatin1String("server")})))
            return true;
    }
    for (const QJsonValue &remoteValue : dns.value(QStringLiteral("remote")).toArray()) {
        const QJsonObject remote = remoteValue.toObject();
        if (remote.value(QStringLiteral("error")).toString().trimmed().isEmpty()
            && !remote.value(QStringLiteral("status")).toString().trimmed().isEmpty())
            return true;
    }
    return false;
}

bool hasPopulatedDiagnosis(const QJsonObject &diagnosis)
{
    if (diagnosis.isEmpty())
        return false;
    return hasPopulatedDNS(diagnosis.value(QStringLiteral("dns")).toObject())
        || hasPopulatedDNS(diagnosis.value(QStringLiteral("delegation")).toObject())
        || hasNonEmptyArrayField(diagnosis, {
               QLatin1String("reachability"), QLatin1String("http"), QLatin1String("tls"),
               QLatin1String("mail"), QLatin1String("services"), QLatin1String("path"),
               QLatin1String("findings"),
           })
        || !diagnosis.value(QStringLiteral("policies")).toObject().isEmpty();
}

bool hasPopulatedInvestigation(const QJsonObject &investigation)
{
    if (investigation.isEmpty())
        return false;
    return !investigation.value(QStringLiteral("summary")).toString().trimmed().isEmpty()
        || hasNonEmptyArrayField(investigation, {
               QLatin1String("components"), QLatin1String("networks"),
               QLatin1String("related"), QLatin1String("links"), QLatin1String("findings"),
           })
        || !investigation.value(QStringLiteral("homepage")).toObject().isEmpty();
}

bool populatedResults(const QJsonObject &report)
{
    return hasPopulatedRegistration(report.value(QStringLiteral("registration")).toObject())
        || hasPopulatedDNS(report.value(QStringLiteral("dns")).toObject())
        || hasPopulatedDiagnosis(report.value(QStringLiteral("diagnosis")).toObject())
        || hasPopulatedInvestigation(report.value(QStringLiteral("investigation")).toObject())
        || !report.value(QStringLiteral("findings")).toArray().isEmpty();
}

QStringList errorMessages(const QJsonArray &errors)
{
    QStringList messages;
    for (const QJsonValue &value : errors)
        messages.append(value.toObject().value(QStringLiteral("message")).toString());
    return messages;
}

} // namespace

BatchTableModel::BatchTableModel(QObject *parent)
    : QAbstractTableModel(parent)
{
}

int BatchTableModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

int BatchTableModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QVariant BatchTableModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_rows.size())
        return {};
    const Row &row = m_rows.at(index.row());
    if (role == ItemIndexRole || role == Qt::UserRole)
        return index.row();
    if (role == StatusCategoryRole)
        return row.statusCategory;
    if (role == Qt::ToolTipRole && index.column() == DnsRecordsColumn)
        return row.dnsRecordTypes.isEmpty() ? QVariant() : tr("Record types: %1").arg(row.dnsRecordTypes);
    if (role != Qt::DisplayRole && role != Qt::EditRole)
        return {};
    switch (index.column()) {
    case TargetColumn:
        return row.target;
    case StateColumn:
        return row.state;
    case ExpirationColumn:
        return row.expiration;
    case RegistrarColumn:
        return row.registrar;
    case DnsRecordsColumn:
        return row.dnsRecordCount;
    case StackColumn:
        return row.summary;
    case ProtocolColumn:
        return row.protocol;
    case ErrorColumn:
        return row.error;
    default:
        return {};
    }
}

QVariant BatchTableModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return QAbstractTableModel::headerData(section, orientation, role);
    switch (section) {
    case TargetColumn:
        return tr("Target");
    case StateColumn:
        return tr("State");
    case ExpirationColumn:
        return tr("Expiration");
    case RegistrarColumn:
        return tr("Registrar");
    case DnsRecordsColumn:
        return tr("DNS Records");
    case StackColumn:
        return tr("Stack");
    case ProtocolColumn:
        return tr("Protocol");
    case ErrorColumn:
        return tr("Error");
    default:
        return {};
    }
}

Qt::ItemFlags BatchTableModel::flags(const QModelIndex &index) const
{
    if (!index.isValid())
        return Qt::NoItemFlags;
    return Qt::ItemIsEnabled | Qt::ItemIsSelectable;
}

void BatchTableModel::setTargets(const QStringList &targets)
{
    beginResetModel();
    m_rows = QVector<Row>(targets.size());
    for (int index = 0; index < targets.size(); ++index) {
        Row &row = m_rows[index];
        row.item = QJsonObject{{QStringLiteral("input"), targets.at(index)}};
        row.pending = true;
        row.stateOverride = tr("Queued");
        recompute(row);
    }
    endResetModel();
}

void BatchTableModel::setItems(const QVector<QJsonObject> &items)
{
    beginResetModel();
    m_rows = QVector<Row>(items.size());
    for (int index = 0; index < items.size(); ++index) {
        m_rows[index].item = items.at(index);
        recompute(m_rows[index]);
    }
    endResetModel();
}

void BatchTableModel::setItem(int index, const QJsonObject &item)
{
    if (index < 0 || index >= m_rows.size())
        return;
    Row &row = m_rows[index];
    row.item = item;
    row.pending = false;
    row.stateOverride.clear();
    row.terminalError.clear();
    recompute(row);
    emit dataChanged(this->index(index, 0), this->index(index, ColumnCount - 1));
}

QJsonObject BatchTableModel::item(int index) const
{
    return index >= 0 && index < m_rows.size() ? m_rows.at(index).item : QJsonObject();
}

QVector<QJsonObject> BatchTableModel::items() const
{
    QVector<QJsonObject> result(m_rows.size());
    for (int index = 0; index < m_rows.size(); ++index)
        result[index] = m_rows.at(index).item;
    return result;
}

void BatchTableModel::markPending(int index, const QString &state)
{
    if (index < 0 || index >= m_rows.size())
        return;
    Row &row = m_rows[index];
    row.pending = true;
    row.stateOverride = state;
    row.terminalError.clear();
    recompute(row);
    emit dataChanged(this->index(index, 0), this->index(index, ColumnCount - 1));
}

void BatchTableModel::settlePending(bool canceled, const QString &error)
{
    bool changed = false;
    for (Row &row : m_rows) {
        if (!row.pending)
            continue;
        row.pending = false;
        row.stateOverride = canceled ? tr("Canceled") : tr("Failed");
        row.terminalError = error;
        recompute(row);
        changed = true;
    }
    if (changed && !m_rows.isEmpty())
        emit dataChanged(index(0, 0), index(m_rows.size() - 1, ColumnCount - 1));
}

bool BatchTableModel::hasPopulatedResults(const QJsonObject &report)
{
    return populatedResults(report);
}

bool BatchTableModel::needsRawFetch(const QJsonObject &item)
{
    return item.value(QStringLiteral("raw_omitted")).toBool()
        && item.value(QStringLiteral("raw_available")).toBool()
        && item.value(QStringLiteral("raw_sources")).toArray().isEmpty();
}

void BatchTableModel::recompute(Row &row) const
{
    const QJsonObject item = row.item;
    const QJsonObject report = item.value(QStringLiteral("report")).toObject();
    const QJsonObject registration = report.value(QStringLiteral("registration")).toObject();
    const QJsonObject object = registration.value(QStringLiteral("object")).toObject();
    const QJsonObject route = registration.value(QStringLiteral("route")).toObject();
    QJsonObject dns = report.value(QStringLiteral("dns")).toObject();
    if (dns.isEmpty())
        dns = report.value(QStringLiteral("diagnosis")).toObject().value(QStringLiteral("dns")).toObject();
    const QJsonArray dnsRecords = dnsOperationRecords(dns);
    const QJsonArray errors = report.value(QStringLiteral("errors")).toArray();
    const bool hasErrors = !errors.isEmpty();

    row.target = item.value(QStringLiteral("input")).toString();
    row.expiration = eventDate(registration, {QStringLiteral("expiration"), QStringLiteral("expiry"), QStringLiteral("expires")});
    row.registrar = object.value(QStringLiteral("registrar")).toString();
    row.dnsRecordCount = dns.isEmpty() ? QVariant() : QVariant(dnsRecords.size());
    row.dnsRecordTypes = dnsRecordTypes(dnsRecords);
    row.summary = report.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("summary")).toString();
    row.protocol = route.value(QStringLiteral("protocol")).toString().toUpper();
    row.error = !row.terminalError.isEmpty() ? row.terminalError : errorMessages(errors).join(QStringLiteral("; "));
    if (!row.stateOverride.isEmpty()) {
        row.state = row.stateOverride;
        row.statusCategory = row.pending ? PendingStatus : ErrorStatus;
    } else {
        const bool partial = hasErrors && populatedResults(report);
        row.state = !hasErrors ? tr("Complete") : (partial ? tr("Partial") : tr("Failed"));
        row.statusCategory = !hasErrors ? OkStatus : (partial ? PartialStatus : ErrorStatus);
    }
}

BatchFilterProxyModel::BatchFilterProxyModel(QObject *parent)
    : QSortFilterProxyModel(parent)
{
    setDynamicSortFilter(true);
    setSortCaseSensitivity(Qt::CaseInsensitive);
    setFilterCaseSensitivity(Qt::CaseInsensitive);
}

void BatchFilterProxyModel::setSearchText(const QString &text)
{
    if (m_searchText == text)
        return;
#if QT_VERSION >= QT_VERSION_CHECK(6, 9, 0)
    beginFilterChange();
    m_searchText = text;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    m_searchText = text;
    invalidateFilter();
#endif
}

void BatchFilterProxyModel::setStatusFilter(int category)
{
    if (m_statusFilter == category)
        return;
#if QT_VERSION >= QT_VERSION_CHECK(6, 9, 0)
    beginFilterChange();
    m_statusFilter = category;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    m_statusFilter = category;
    invalidateFilter();
#endif
}

bool BatchFilterProxyModel::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const
{
    const QModelIndex state = sourceModel()->index(sourceRow, BatchTableModel::StateColumn, sourceParent);
    if (m_statusFilter >= 0 && state.data(BatchTableModel::StatusCategoryRole).toInt() != m_statusFilter)
        return false;
    if (m_searchText.trimmed().isEmpty())
        return true;
    const QString needle = m_searchText.trimmed();
    for (const int column : {BatchTableModel::TargetColumn, BatchTableModel::RegistrarColumn, BatchTableModel::StackColumn}) {
        const QModelIndex index = sourceModel()->index(sourceRow, column, sourceParent);
        if (index.data().toString().contains(needle, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

bool BatchFilterProxyModel::lessThan(const QModelIndex &left, const QModelIndex &right) const
{
    const QVariant leftValue = sourceModel()->data(left);
    const QVariant rightValue = sourceModel()->data(right);
    if (leftValue.userType() == QMetaType::Int && rightValue.userType() == QMetaType::Int)
        return leftValue.toInt() < rightValue.toInt();
    return leftValue.toString().compare(rightValue.toString(), Qt::CaseInsensitive) < 0;
}
