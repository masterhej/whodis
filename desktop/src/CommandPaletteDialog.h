#pragma once

#include <functional>
#include <string>
#include <vector>

#include <nuski/ui/overlays.h>

class CommandPaletteDialog final {
public:
    void addCommand(std::string label, std::function<void()> execute, bool enabled = true);
    nuski::ui::ModalDialog& run(nuski::ui::OverlayStack&, nuski::ui::UiContext&) const;

private:
    struct Command {
        std::string label;
        std::function<void()> execute;
        bool enabled;
    };
    class Palette;
    std::vector<Command> commands_;
};
