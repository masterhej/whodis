#include "CompareDialog.h"

#include "AdaptiveItemView.h"
#include "ResultWidget.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QTableWidget>
#include <QVBoxLayout>

namespace {
QString fields(const QJsonObject &object, const QStringList &keys)
{
    QJsonObject selected;
    for (const auto &key : keys)
        selected.insert(key, object.value(key));
    return ReportView::details(selected);
}

QString sorted(QStringList values)
{
    values.removeDuplicates();
    values.sort();
    return values.join('\n');
}

QString nameserver(QString name)
{
    name = name.trimmed().toLower();
    if (name.endsWith('.'))
        name.chop(1);
    return name;
}

QStringList summarize(const QJsonObject &report)
{
    using namespace ReportView;
    const auto object = report["registration"].toObject()["object"].toObject();
    const auto dns = reportDNS(report);
    const auto diagnosis = report["diagnosis"].toObject();
    const auto investigation = report["investigation"].toObject();
    QStringList expiration, nameservers, records, stack, checks, tls;
    for (const auto &value : object["events"].toArray()) {
        const auto event = value.toObject();
        if (event["action"].toString().contains("expir", Qt::CaseInsensitive))
            expiration << event["date"].toString();
    }
    for (const auto &value : object["nameservers"].toArray())
        nameservers << nameserver(value.toString());
    for (const auto &value : operationRecords(dns)) {
        const auto record = value.toObject();
        auto data = record["value"].toString();
        if (record["type"] == "NS") {
            data = nameserver(data);
            nameservers << data;
        }
        records << record["name"].toString() + " " + record["type"].toString() + " " + data;
    }
    for (const auto &value : diagnosis["tls"].toArray())
        tls << fields(value.toObject(), {"server_name", "version", "issuer", "subject", "not_after", "verified", "error", "dns_names"});
    for (const auto &value : investigation["components"].toArray())
        stack << fields(value.toObject(), {"name", "version", "role"});
    for (const auto &value : investigation["networks"].toArray())
        stack << fields(value.toObject(), {"address", "provider", "cloud_provider", "cloud_service", "cloud_region",
                                          "cloud_prefix", "origin_asn", "rpki_status"});
    for (const auto &value : findings(report))
        checks << fields(value.toObject(), {"id", "severity", "title", "summary"});
    auto hygiene = dns["dnssec_hygiene"].toObject();
    hygiene.remove("findings");
    return {fields(object, {"registrar", "registrar_iana_id", "registry", "name", "handle", "status"}),
            sorted(expiration), (fields(object, {"dnssec", "secure_dns"}) + "\n" + details(hygiene)).trimmed(),
            sorted(nameservers), sorted(records), sorted(tls),
            fields(diagnosis, {"spf", "dmarc", "policies", "null_mx", "tlsa", "mta_sts"}), sorted(stack), sorted(checks)};
}
}

CompareDialog::CompareDialog(const QList<QJsonObject> &items, int selected, QWidget *parent)
    : QDialog(parent), m_left(new QComboBox(this)), m_right(new QComboBox(this)), m_table(new QTableWidget(this))
{
    setWindowTitle(tr("Compare Tabs Side by Side"));
    resize(1000, 660);
    auto *layout = new QVBoxLayout(this);
    auto *selectors = new QHBoxLayout;
    selectors->addWidget(m_left, 1);
    selectors->addWidget(m_right, 1);
    layout->addLayout(selectors);
    layout->addWidget(m_table, 1);
    m_table->setObjectName("sideBySideTable");
    m_table->setColumnCount(3);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    AdaptiveItemView::configure(m_table, "compare/layout", {2, 5, 5});
    for (const auto &item : items) {
        const auto report = item["report"].toObject();
        const auto target = report["subject"].toObject()["canonical"].toString(item["input"].toString());
        const auto label = tr("%1 · %2   %3").arg(m_summaries.size() + 1).arg(target, report["operation"].toString());
        m_left->addItem(label);
        m_right->addItem(label);
        m_summaries.append(summarize(report));
    }
    m_left->setCurrentIndex(selected);
    m_right->setCurrentIndex(selected == 0 ? 1 : 0);
    connect(m_left, &QComboBox::currentIndexChanged, this, &CompareDialog::refresh);
    connect(m_right, &QComboBox::currentIndexChanged, this, &CompareDialog::refresh);
    refresh();
}

void CompareDialog::refresh()
{
    if (m_left->currentIndex() < 0 || m_right->currentIndex() < 0)
        return;
    const QStringList labels{tr("Registration"), tr("Expiration"), tr("DNSSEC"), tr("Nameservers"),
                             tr("DNS Records"), tr("TLS"), tr("Mail Auth"), tr("Stack / Cloud"), tr("Findings")};
    m_table->setHorizontalHeaderLabels({tr("Section"), m_left->currentText(), m_right->currentText()});
    m_table->setRowCount(labels.size());
    for (int row = 0; row < labels.size(); ++row) {
        const QStringList values{labels.at(row), m_summaries.at(m_left->currentIndex()).at(row),
                                 m_summaries.at(m_right->currentIndex()).at(row)};
        for (int col = 0; col < values.size(); ++col) {
            auto *item = new QTableWidgetItem(values.at(col).isEmpty() ? "—" : values.at(col));
            if (values[1] != values[2]) {
                item->setBackground(QColor(235, 166, 30, 85));
                auto font = item->font();
                font.setBold(col == 0);
                item->setFont(font);
                item->setToolTip(tr("Different"));
            }
            m_table->setItem(row, col, item);
        }
    }
    AdaptiveItemView::refresh(m_table);
}
