#include "SnapshotAuditDialog.h"

#include "AdaptiveItemView.h"
#include "EngineClient.h"
#include "ResultWidget.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QTableWidget>
#include <QTabWidget>
#include <QVBoxLayout>

namespace {
QComboBox *selector(QWidget *parent, const QString &name)
{
    auto *box = new QComboBox(parent);
    box->setObjectName(name);
    box->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    return box;
}

QTableWidget *table(QWidget *page, const QString &name, const QStringList &headers, const QList<int> &weights)
{
    auto *view = new QTableWidget(0, headers.size(), page);
    view->setObjectName(name);
    view->setHorizontalHeaderLabels(headers);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->setAlternatingRowColors(true);
    AdaptiveItemView::configure(view, "audit/" + name, weights);
    return view;
}

void appendRow(QTableWidget *view, const QStringList &cells)
{
    const int row = view->rowCount();
    view->insertRow(row);
    for (int i = 0; i < cells.size(); ++i)
        view->setItem(row, i, new QTableWidgetItem(cells.at(i)));
}
}

SnapshotAuditDialog::SnapshotAuditDialog(EngineClient *engine, const QString &token, QWidget *parent)
    : QDialog(parent), m_engine(engine), m_token(token), m_tabs(new QTabWidget(this)), m_status(new QLabel(this))
{
    setWindowTitle(tr("Snapshots, Diff and Policy Check"));
    resize(980, 690);
    auto *layout = new QVBoxLayout(this);
    layout->addWidget(m_tabs, 1);
    m_status->setTextFormat(Qt::PlainText);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);
    buildSnapshots();
    buildDiff();
    buildCheck();
    connect(engine, &EngineClient::responseReceived, this, &SnapshotAuditDialog::complete);
    connect(engine, &EngineClient::requestFailed, this, [this](const QString &id, const QString &, const QString &message) {
        if (id == m_request) {
            m_request.clear();
            m_tabs->setEnabled(true);
            m_status->setText(message);
        }
    });
    connect(this, &QDialog::finished, this, [this] {
        if (!m_request.isEmpty() && m_tabs->currentIndex() == 1 && m_live->isChecked())
            m_engine->cancel(m_request);
    });
    refresh();
}

void SnapshotAuditDialog::buildSnapshots()
{
    auto *page = new QWidget(m_tabs);
    m_tabs->addTab(page, tr("Snapshots"));
    auto *layout = new QVBoxLayout(page);
    auto *actions = new QHBoxLayout;
    m_label = new QLineEdit(page);
    m_label->setPlaceholderText(tr("Optional snapshot label"));
    actions->addWidget(m_label, 1);
    const auto button = [this, page](QHBoxLayout *row, const QString &name, void (SnapshotAuditDialog::*slot)()) {
        auto *action = new QPushButton(name, page);
        row->addWidget(action);
        connect(action, &QPushButton::clicked, this, slot);
        return action;
    };
    button(actions, tr("Save Active Result"), &SnapshotAuditDialog::saveSnapshot)->setEnabled(!m_token.isEmpty());
    button(actions, tr("Import…"), &SnapshotAuditDialog::importSnapshot);
    button(actions, tr("Refresh"), &SnapshotAuditDialog::refresh);
    layout->addLayout(actions);
    actions = new QHBoxLayout;
    m_snapshot = selector(page, "snapshotSelector");
    actions->addWidget(m_snapshot, 1);
    layout->addLayout(actions);
    m_reports = selector(page, "snapshotReport");
    layout->addWidget(m_reports);
    m_reports->hide();
    m_result = new ResultWidget(page);
    layout->addWidget(m_result, 1);
    connect(m_result, &ResultWidget::pivotRequested, this, &SnapshotAuditDialog::pivotRequested);
    connect(m_result, &ResultWidget::investigateRequested, this, [this](const QString &target) {
        emit pivotRequested(target, "investigate");
    });
    connect(m_snapshot, &QComboBox::currentIndexChanged, this, [this] {
        m_reports->clear();
        m_reports->hide();
        m_result->clearResult();
    });
    connect(m_reports, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (index >= 0)
            m_result->setReportItem({{"input", m_reports->currentText()}, {"report", m_reports->currentData().toJsonObject()}});
    });
    for (auto *action : {button(actions, tr("Show"), &SnapshotAuditDialog::showSnapshot),
                         button(actions, tr("Export…"), &SnapshotAuditDialog::exportSnapshot),
                         button(actions, tr("Remove…"), &SnapshotAuditDialog::removeSnapshot)}) {
        action->setEnabled(false);
        connect(m_snapshot, &QComboBox::currentIndexChanged, action, [action](int index) {
            action->setEnabled(index >= 0);
        });
    }
}

void SnapshotAuditDialog::buildDiff()
{
    auto *page = new QWidget(m_tabs);
    m_tabs->addTab(page, tr("Diff"));
    auto *layout = new QVBoxLayout(page);
    auto *form = new QFormLayout;
    m_before = selector(page, "diffBefore");
    m_after = selector(page, "diffAfter");
    form->addRow(tr("Before"), m_before);
    form->addRow(tr("After"), m_after);
    layout->addLayout(form);
    m_live = new QCheckBox(tr("Compare with a live replay of the first snapshot"), page);
    m_live->setObjectName("diffLive");
    m_allow = new QCheckBox(tr("Allow custom endpoints from this snapshot"), page);
    m_allow->setObjectName("allowCustomEndpoints");
    m_allow->setEnabled(false);
    layout->addWidget(m_live);
    layout->addWidget(m_allow);
    connect(m_live, &QCheckBox::toggled, m_after, &QWidget::setDisabled);
    connect(m_live, &QCheckBox::toggled, m_allow, &QWidget::setEnabled);
    connect(m_live, &QCheckBox::toggled, this, [this] { m_allow->setChecked(false); });
    connect(m_before, &QComboBox::currentIndexChanged, this, [this] { m_allow->setChecked(false); });
    auto *run = new QPushButton(tr("Run Diff"), page);
    connect(run, &QPushButton::clicked, this, &SnapshotAuditDialog::runDiff);
    layout->addWidget(run);
    m_diff = table(page, "diffTable", {tr("Path"), tr("Change"), tr("Before"), tr("After")}, {4, 2, 5, 5});
    layout->addWidget(m_diff, 1);
}

void SnapshotAuditDialog::buildCheck()
{
    auto *page = new QWidget(m_tabs);
    m_tabs->addTab(page, tr("Policy Check"));
    auto *layout = new QVBoxLayout(page);
    auto *form = new QFormLayout;
    m_source = selector(page, "checkSource");
    m_against = selector(page, "checkAgainst");
    m_scrutiny = selector(page, "scrutiny");
    m_scrutiny->addItems({"basic", "standard", "strict"});
    m_scrutiny->setCurrentIndex(1);
    form->addRow(tr("Check"), m_source);
    form->addRow(tr("Baseline"), m_against);
    form->addRow(tr("Scrutiny"), m_scrutiny);
    layout->addLayout(form);
    m_policy = new QPlainTextEdit(page);
    m_policy->setObjectName("policyYaml");
    m_policy->setPlaceholderText(tr("Optional policy YAML"));
    layout->addWidget(m_policy, 1);
    auto *buttons = new QHBoxLayout;
    auto *load = new QPushButton(tr("Load YAML…"), page);
    auto *run = new QPushButton(tr("Run Check"), page);
    connect(load, &QPushButton::clicked, this, &SnapshotAuditDialog::loadPolicy);
    connect(run, &QPushButton::clicked, this, &SnapshotAuditDialog::runCheck);
    buttons->addWidget(load);
    buttons->addWidget(run);
    layout->addLayout(buttons);
    m_checks = table(page, "policyTable", {tr("Rule"), tr("Subject"), tr("Status"), tr("Severity"),
                    tr("Message"), tr("Evidence")}, {3, 3, 2, 2, 5, 4});
    layout->addWidget(m_checks, 3);
}

void SnapshotAuditDialog::begin(const QString &id)
{
    m_request = id;
    m_tabs->setEnabled(false);
    m_status->setText(tr("Working…"));
}

void SnapshotAuditDialog::refresh()
{
    begin(m_engine->requestSnapshotList());
}

void SnapshotAuditDialog::saveSnapshot()
{
    if (!m_token.isEmpty())
        begin(m_engine->requestSnapshotSave(m_token, m_label->text().trimmed()));
}

void SnapshotAuditDialog::showSnapshot()
{
    if (m_snapshot->currentIndex() >= 0)
        begin(m_engine->requestSnapshotShow(m_snapshot->currentData().toString()));
}

void SnapshotAuditDialog::removeSnapshot()
{
    const auto reference = m_snapshot->currentData().toString();
    if (reference.isEmpty())
        return;
    const QPointer<SnapshotAuditDialog> guard(this);
    const auto answer = QMessageBox::question(this, tr("Remove snapshot"),
        tr("Permanently remove snapshot %1?").arg(reference), QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (guard && answer == QMessageBox::Yes)
        begin(m_engine->requestSnapshotRemove(reference));
}

void SnapshotAuditDialog::exportSnapshot()
{
    const auto reference = m_snapshot->currentData().toString();
    if (reference.isEmpty())
        return;
    const QPointer<SnapshotAuditDialog> guard(this);
    const auto path = QFileDialog::getSaveFileName(this, tr("Export snapshot"), "snapshot.whodis.json", tr("JSON (*.json)"));
    if (!guard || path.isEmpty())
        return;
    m_exportPath = path;
    begin(m_engine->request("snapshot.export", {{"reference", reference}}));
}

void SnapshotAuditDialog::importSnapshot()
{
    const QPointer<SnapshotAuditDialog> guard(this);
    const auto label = m_label->text().trimmed();
    const auto path = QFileDialog::getOpenFileName(this, tr("Import snapshot"), {}, tr("JSON (*.json)"));
    if (guard && !path.isEmpty())
        begin(m_engine->request("snapshot.import", {{"path", path}, {"label", label}}));
}

void SnapshotAuditDialog::runDiff()
{
    const bool live = m_live->isChecked();
    if (m_before->currentIndex() < 0 || (!live && m_after->currentIndex() < 0)) {
        m_status->setText(tr("Select snapshots first."));
        return;
    }
    QJsonObject params{{"before", m_before->currentData().toString()}, {"live", live},
                       {"allow_custom_endpoints", live && m_allow->isChecked()}};
    if (!live)
        params["after"] = m_after->currentData().toString();
    m_diff->setRowCount(0);
    begin(m_engine->requestDiff(params));
}

void SnapshotAuditDialog::loadPolicy()
{
    const QPointer<SnapshotAuditDialog> guard(this);
    const auto path = QFileDialog::getOpenFileName(this, tr("Load policy"), {}, tr("YAML (*.yaml *.yml)"));
    if (!guard || path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        m_status->setText(file.errorString());
        return;
    }
    const auto bytes = file.read((2 << 20) + 1);
    if (bytes.size() > (2 << 20) || file.error() != QFile::NoError)
        m_status->setText(tr("Cannot read policy. The file must be at most 2 MiB."));
    else
        m_policy->setPlainText(QString::fromUtf8(bytes));
}

void SnapshotAuditDialog::runCheck()
{
    if (m_source->currentIndex() < 0) {
        m_status->setText(tr("Choose a snapshot or run an investigation first."));
        return;
    }
    QJsonObject params{{"scrutiny", m_scrutiny->currentText()}};
    if (m_source->currentData().isValid())
        params["snapshot"] = m_source->currentData().toString();
    else
        params["token"] = m_token;
    if (m_against->currentData().isValid())
        params["against"] = m_against->currentData().toString();
    if (!m_policy->toPlainText().trimmed().isEmpty())
        params["policy_yaml"] = m_policy->toPlainText();
    m_checks->setRowCount(0);
    begin(m_engine->requestCheck(params));
}

void SnapshotAuditDialog::complete(const QString &id, const QString &method, const QJsonValue &value)
{
    if (id != m_request || id.isEmpty())
        return;
    m_request.clear();
    m_tabs->setEnabled(true);
    m_status->clear();
    const auto payload = value.toObject();
    if (method == "snapshot.list")
        populateList(payload["snapshots"].toArray());
    else if (method == "snapshot.show")
        populateReports(payload["batch"].toObject()["reports"].toArray());
    else if (method == "snapshot.export") {
        QSaveFile file(m_exportPath);
        const auto content = payload["content"].toString().toUtf8();
        if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            m_status->setText(file.errorString());
        else
            m_status->setText(tr("Snapshot exported."));
    } else if (method == "diff.run")
        displayDiff(payload);
    else if (method == "check.run")
        displayCheck(payload);
    else
        refresh();
}

void SnapshotAuditDialog::populateList(const QJsonArray &snapshots)
{
    const QList<QComboBox *> selectors{m_snapshot, m_before, m_after, m_source, m_against};
    for (auto *box : selectors)
        box->clear();
    if (!m_token.isEmpty())
        m_source->addItem(tr("Active result"));
    m_against->addItem(tr("No baseline"));
    for (const auto &value : snapshots) {
        const auto entry = value.toObject();
        const auto id = entry["id"].toString();
        const auto name = QStringList{entry["label"].toString(), ReportView::details(entry["targets"]),
            entry["created_at"].toString(), id}.join("  ");
        for (auto *box : selectors)
            box->addItem(name.trimmed(), id);
    }
    if (snapshots.size() >= 2)
        m_before->setCurrentIndex(1);
    m_status->setText(tr("%1 saved snapshots").arg(snapshots.size()));
}

void SnapshotAuditDialog::populateReports(const QJsonArray &reports)
{
    m_reports->clear();
    m_reports->setVisible(reports.size() > 1);
    m_result->clearResult();
    for (const auto &value : reports) {
        const auto report = value.toObject();
        m_reports->addItem(report["subject"].toObject()["canonical"].toString(), report);
    }
}

void SnapshotAuditDialog::displayDiff(const QJsonObject &payload)
{
    for (const auto &value : payload["changes"].toArray()) {
        const auto change = value.toObject();
        appendRow(m_diff, {change["path"].toString(), change["kind"].toString(),
                           ReportView::details(change["before"]), ReportView::details(change["after"])});
        const int row = m_diff->rowCount() - 1;
        m_diff->item(row, 2)->setBackground(QColor(210, 60, 55, 60));
        m_diff->item(row, 3)->setBackground(QColor(20, 177, 80, 60));
    }
    AdaptiveItemView::refresh(m_diff);
    m_status->setText(tr("%1 changes  %2").arg(m_diff->rowCount()).arg(ReportView::details(payload["warnings"])));
}

void SnapshotAuditDialog::displayCheck(const QJsonObject &payload)
{
    for (const auto &value : payload["results"].toArray()) {
        const auto rule = value.toObject();
        appendRow(m_checks, {rule["rule_id"].toString(), rule["subject"].toObject()["canonical"].toString(),
            rule["status"].toString(), rule["severity"].toString(), rule["message"].toString(), ReportView::details(rule["evidence"])});
    }
    AdaptiveItemView::refresh(m_checks);
    auto summary = ReportView::details(payload["summary"]);
    m_status->setText(summary.replace("\n", "   ") + "   " + ReportView::details(payload["errors"]));
}
