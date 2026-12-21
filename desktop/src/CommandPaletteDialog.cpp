#include "CommandPaletteDialog.h"

#include "DataGridView.h"
#include "ReportFormat.h"

#include <nuski/ui/text_controls.h>

using namespace nuski::ui;
using namespace nuski::window;

namespace {
class SearchField final : public LineEdit {
public:
    DataGridView* list = nullptr;

    void paint(Painter& painter, UiContext& ctx) override
    {
        // The default muted placeholder can fall below 4.5:1 on a sunken field.
        const auto muted = ctx.theme.textMuted;
        ctx.theme.textMuted = nuski::ensureContrast(muted, ctx.theme.surfaceSunken);
        LineEdit::paint(painter, ctx);
        ctx.theme.textMuted = muted;
    }


    bool onKey(const KeyEvent& event, UiContext& ctx) override
    {
        if (event.pressed && (event.key == Key::Up || event.key == Key::Down)) {
            list->onKey(event, ctx);
            return true;
        }
        return LineEdit::onKey(event, ctx);
    }
};
}

class CommandPaletteDialog::Palette final : public ModalDialog {
public:
    Palette(const std::vector<Command>& commands, OverlayStack& stack, UiContext& ctx)
        : ModalDialog("Command Palette"), commands_(commands)
        , query_(body.emplace<SearchField>()), list_(body.emplace<DataGridView>())
    {
        semanticId = "commandPalette";
        accessibleName = "Command Palette";
        preferred = {500, 410};
        body.flexGrow = 1;
        buttonBar.visible = false;
        query_.semanticId = "paletteQuery";
        query_.accessibleName = query_.placeholder = "Search commands and recent targets";
        query_.list = &list_;
        list_.semanticId = "paletteCommands";
        list_.accessibleName = "Commands and recent targets";
        list_.flexGrow = 1;
        list_.setColumns({{"Command", 1, 450}});
        list_.setSelectionMode(DataGridView::SelectionMode::RowsSingle);
        const auto weak = nuski::WeakRef(*this);
        keep(query_.changed.connect(weak, &Palette::filter));
        keep(query_.escapePressed.connect(weak, &Palette::reject));
        keep(query_.enterPressed.connect(weak, [](Palette& self) { self.activate(self.list_.currentRow()); }));
        keep(list_.cellActivated.connect(weak, [](Palette& self, std::size_t row, std::size_t) {
            self.activate(row);
        }));
        close_ = finished.connect([this, &stack, &ctx](bool) {
            if (stack.top() == this)
                stack.close(ctx);
        });
        filter({});
    }

    void onDismiss(UiContext& ctx) override
    {
        close_.disconnect();
        ModalDialog::onDismiss(ctx);
    }

    void arrange(RectF box) override
    {
        ModalDialog::arrange(box);
        list_.setColumnWidth(0, list_.bounds.width - 10);
    }

private:
    void filter(std::string_view text)
    {
        const auto needle = ReportView::caseFold(JsonUtil::trimAscii(text));
        std::vector<DataGridView::Row> rows;
        visible_.clear();
        auto first = DataGridView::none;
        for (const auto& command : commands_) {
            if (ReportView::caseFold(command.label).find(needle) == std::string::npos)
                continue;
            if (command.enabled && first == DataGridView::none)
                first = rows.size();
            visible_.push_back(&command);
            rows.push_back({{{command.label}}});
            rows.back().selectable = command.enabled;
        }
        list_.setRows(std::move(rows));
        if (first != DataGridView::none)
            list_.selectRow(first);
    }

    void activate(std::size_t row)
    {
        if (row >= visible_.size() || !visible_[row]->enabled)
            return;
        auto callback = visible_[row]->execute;
        accept();
        if (callback)
            callback();
    }

    const std::vector<Command> commands_;
    std::vector<const Command*> visible_;
    SearchField& query_;
    DataGridView& list_;
    nuski::ScopedConnection close_;
};

void CommandPaletteDialog::addCommand(std::string label, std::function<void()> execute, bool enabled)
{
    commands_.push_back({std::move(label), std::move(execute), enabled});
}

ModalDialog& CommandPaletteDialog::run(OverlayStack& stack, UiContext& ctx) const
{
    auto palette = std::make_unique<Palette>(commands_, stack, ctx);
    auto& dialog = *palette;
    stack.push(std::move(palette), ctx);
    ctx.focus(dialog.find("paletteQuery"));
    return dialog;
}
