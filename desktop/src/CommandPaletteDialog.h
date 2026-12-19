#pragma once

#include <QDialog>
#include <functional>

class QLineEdit;
class QListWidget;

class CommandPaletteDialog final : public QDialog
{
    Q_OBJECT
public:
    explicit CommandPaletteDialog(QWidget *parent = nullptr);
    void addCommand(const QString &label, std::function<void()> execute, bool enabled = true);
    void run();

private:
    bool eventFilter(QObject *watched, QEvent *event) override;
    void filter(const QString &text);
    QLineEdit *m_query;
    QListWidget *m_list;
    QList<std::function<void()>> m_commands;
};
