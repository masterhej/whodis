#include "CommandPaletteDialog.h"

#include <QKeyEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QVBoxLayout>

CommandPaletteDialog::CommandPaletteDialog(QWidget *parent)
    : QDialog(parent), m_query(new QLineEdit(this)), m_list(new QListWidget(this))
{
    setWindowTitle(tr("Command Palette"));
    resize(500, 410);
    auto *layout = new QVBoxLayout(this);
    m_query->setPlaceholderText(tr("Search commands and recent targets"));
    layout->addWidget(m_query);
    layout->addWidget(m_list);
    m_query->installEventFilter(this);
    connect(m_query, &QLineEdit::textChanged, this, &CommandPaletteDialog::filter);
    connect(m_query, &QLineEdit::returnPressed, this, &QDialog::accept);
    connect(m_list, &QListWidget::itemActivated, this, &QDialog::accept);
}

void CommandPaletteDialog::addCommand(const QString &label, std::function<void()> execute, bool enabled)
{
    auto *item = new QListWidgetItem(label, m_list);
    if (!enabled)
        item->setFlags(Qt::NoItemFlags);
    m_commands.append(std::move(execute));
}

void CommandPaletteDialog::filter(const QString &text)
{
    int first = -1;
    for (int i = 0; i < m_list->count(); ++i) {
        auto *item = m_list->item(i);
        item->setHidden(!item->text().contains(text.trimmed(), Qt::CaseInsensitive));
        if (first < 0 && !item->isHidden() && item->flags().testFlag(Qt::ItemIsEnabled))
            first = i;
    }
    m_list->setCurrentRow(first);
}

bool CommandPaletteDialog::eventFilter(QObject *watched, QEvent *event)
{
    if (watched != m_query || event->type() != QEvent::KeyPress)
        return false;
    const int key = static_cast<QKeyEvent *>(event)->key();
    if (key != Qt::Key_Up && key != Qt::Key_Down)
        return false;
    const int delta = key == Qt::Key_Up ? -1 : 1;
    for (int i = m_list->currentRow() + delta; i >= 0 && i < m_list->count(); i += delta) {
        const auto *item = m_list->item(i);
        if (!item->isHidden() && item->flags().testFlag(Qt::ItemIsEnabled)) {
            m_list->setCurrentRow(i);
            break;
        }
    }
    return true;
}

void CommandPaletteDialog::run()
{
    filter(m_query->text());
    m_query->setFocus();
    if (exec() == Accepted && m_list->currentRow() >= 0)
        m_commands.at(m_list->currentRow())();
}
