#include "CompareDialog.h"

#include "DataGridView.h"
#include "ReportFormat.h"
#include "WorkbenchControls.h"

using namespace nuski::ui;

namespace {
std::string itemLabel(const JsonUtil::Object& item, std::size_t number)
{
    const auto* report = JsonUtil::getObject(item, "report");
    const auto* subject = report ? JsonUtil::getObject(*report, "subject") : nullptr;
    auto target = JsonUtil::getStringOr(item, "input");
    if (subject)
        target = JsonUtil::getStringOr(*subject, "canonical", target);
    return std::to_string(number) + " · " + target + "   "
        + (report ? JsonUtil::getStringOr(*report, "operation") : "");
}

DataGridView::Row comparisonRow(const ReportView::CompareSection& section)
{
    DataGridView::Row row{{{section.label}, {section.left}, {section.right}}};
    if (section.different) {
        row.cells.front().bold = true;
        for (auto& cell : row.cells) {
            cell.background = nuski::Color{235, 166, 30, 85};
            cell.tooltip = "Different";
        }
    }
    return row;
}
}

CompareDialog& CompareDialog::open(OverlayStack& stack, UiContext& ctx,
                                   std::vector<JsonUtil::Object> items, std::size_t selected)
{
    auto dialog = std::unique_ptr<CompareDialog>(new CompareDialog(std::move(items), selected));
    auto& comparison = *dialog;
    comparison.close_ = comparison.finished.connect([&comparison, &stack, &ctx](bool) {
        if (stack.top() == &comparison)
            stack.close(ctx);
    });
    stack.push(std::move(dialog), ctx);
    return comparison;
}

void CompareDialog::onDismiss(UiContext& ctx)
{
    close_.disconnect();
    ModalDialog::onDismiss(ctx);
}

CompareDialog::CompareDialog(std::vector<JsonUtil::Object> items, std::size_t selected)
    : ModalDialog("Compare Tabs Side by Side"), items_(std::move(items))
{
    semanticId = "compareDialog";
    accessibleName = "Compare Tabs Side by Side";
    preferred = {1000, 660};
    body.flexGrow = 1;
    auto& selectors = body.emplace<GridBox>(std::vector{GridTrack::fr(), GridTrack::fr()}, 10);
    selectors.flexShrink = 0;
    left_ = &selectors.emplace<DynamicComboBox>();
    right_ = &selectors.emplace<DynamicComboBox>();
    left_->semanticId = "compareLeft";
    left_->accessibleName = "Left tab";
    right_->semanticId = "compareRight";
    right_->accessibleName = "Right tab";
    std::vector<std::string> labels;
    for (const auto& item : items_)
        labels.push_back(itemLabel(item, labels.size() + 1));
    left_->setOptions(labels, {}, selected);
    right_->setOptions(std::move(labels), {}, selected == 0 ? 1 : 0);

    table_ = &body.emplace<DataGridView>();
    table_->semanticId = "sideBySideTable";
    table_->accessibleName = "Tab comparison";
    table_->flexGrow = 1;
    refresh();
    table_->configurePersistence("compare/layout", {2, 5, 5});

    const auto weak = nuski::WeakRef(*this);
    for (auto* selector : {left_, right_})
        keep(selector->changed.connect(weak, [](CompareDialog& self, std::size_t) { self.refresh(); }));
    auto& close = buttonBar.emplace<Button>("Close", ButtonVariant::Primary);
    close.semanticId = "compareClose";
    keep(close.clicked.connect(weak, &CompareDialog::accept));
}

void CompareDialog::refresh()
{
    table_->setColumns({{"Section", 2}, {left_->currentText(), 5}, {right_->currentText(), 5}});
    std::vector<DataGridView::Row> rows;
    if (items_.size() >= 2) {
        const auto& left = items_[left_->currentIndex()];
        const auto& right = items_[right_->currentIndex()];
        for (const auto& section : ReportView::compareSections(left, right))
            rows.push_back(comparisonRow(section));
    }
    table_->setRows(std::move(rows));
}
