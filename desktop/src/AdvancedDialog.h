#pragma once

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QPointer>
#include <QStringList>

class EngineClient;
class QCheckBox;
class QComboBox;
class QDialogButtonBox;
class QLineEdit;
class QLabel;
class QPushButton;
class QSpinBox;

class AdvancedDialog final : public QDialog
{
    Q_OBJECT

public:
    explicit AdvancedDialog(QWidget *parent = nullptr);
    QJsonObject options() const;
    QJsonObject persistentOptions() const;
    void setOptions(const QJsonObject &options);
    void setInvestigationLinkProviders(const QJsonArray &providers);
    void setEngineClient(EngineClient *engine);
    void setCloudRangeStatus(const QJsonArray &providers, const QString &message = {});
    bool hasNonDefaultNetworkPolicy() const;

signals:
    void refreshCloudRangesRequested();
    void importCloudRangesRequested(const QString &path, const QString &provider);

private slots:
    void updateState();
    void chooseResearchLinks();
    void refreshCloudRanges();
    void chooseCloudRangeImport();

private:
    QComboBox *m_protocol;
    QComboBox *m_fallback;
    QLineEdit *m_server;
    QLineEdit *m_resolver;
    QComboBox *m_strategy;
    QSpinBox *m_timeout;
    QCheckBox *m_refresh;
    QCheckBox *m_dnssec;
    QCheckBox *m_globalping;
    QCheckBox *m_trace;
    QCheckBox *m_otx;
    QCheckBox *m_rpki;
    QCheckBox *m_ct;
    QCheckBox *m_cloudRanges;
    QPushButton *m_cloudRefresh;
    QPushButton *m_cloudImport;
    QLabel *m_cloudStatus;
    QCheckBox *m_allowPrivate;
    QCheckBox *m_allowInsecureHTTP;
    QSpinBox *m_relatedLimit;
    QLabel *m_researchLinksSummary;
    QPushButton *m_researchLinksButton;
    QLineEdit *m_investigationLink;
    QLineEdit *m_otxEndpoint;
    QDialogButtonBox *m_buttons;
    QPointer<EngineClient> m_engine;
    QJsonArray m_cloudProviders;
    QJsonArray m_investigationLinkProviders;
    QStringList m_researchLinks{QStringLiteral("core")};
};
