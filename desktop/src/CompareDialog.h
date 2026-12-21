#pragma once

#include "JsonUtil.h"

#include <nuski/ui/overlays.h>

class DynamicComboBox;
class DataGridView;

class CompareDialog final : public nuski::ui::ModalDialog {
public:
    static CompareDialog& open(nuski::ui::OverlayStack&, nuski::ui::UiContext&,
                               std::vector<JsonUtil::Object> items, std::size_t selected = 0);
    void onDismiss(nuski::ui::UiContext&) override;

private:
    CompareDialog(std::vector<JsonUtil::Object>, std::size_t selected);
    void refresh();

    std::vector<JsonUtil::Object> items_;
    DynamicComboBox *left_, *right_;
    DataGridView* table_;
    nuski::ScopedConnection close_;
};
