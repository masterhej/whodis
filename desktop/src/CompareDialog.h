#pragma once

#include <QDialog>
#include <QJsonObject>

class QComboBox;
class QTableWidget;

class CompareDialog final : public QDialog
{
    Q_OBJECT
public:
    explicit CompareDialog(const QList<QJsonObject> &items, int selected = 0, QWidget *parent = nullptr);

private:
    void refresh();
    QList<QStringList> m_summaries;
    QComboBox *m_left;
    QComboBox *m_right;
    QTableWidget *m_table;
};
