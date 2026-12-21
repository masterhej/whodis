#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <nuski/core/theme.h>

namespace Appearance {

inline constexpr double MinimumTextContrast = 4.5;
inline constexpr double MinimumHoverSeparation = 1.15;
inline constexpr double MaximumHoverSeparation = 3.0;

enum class ColorGroup : std::size_t {
    Active = 0,
    Inactive = 1,
    Disabled = 2,
    Count = 3,
};

enum class ColorRole : std::size_t {
    Window = 0,
    WindowText,
    Base,
    AlternateBase,
    Text,
    PlaceholderText,
    Button,
    ButtonText,
    BrightText,
    ToolTipBase,
    ToolTipText,
    Highlight,
    HighlightedText,
    Link,
    LinkVisited,
    Light,
    Midlight,
    Mid,
    Dark,
    Shadow,
    Count,
};

struct Palette {
    std::array<std::array<nuski::Color, static_cast<std::size_t>(ColorRole::Count)>,
               static_cast<std::size_t>(ColorGroup::Count)>
        colors{};

    Palette() noexcept;

    [[nodiscard]] nuski::Color color(ColorGroup group, ColorRole role) const noexcept;
    [[nodiscard]] nuski::Color color(ColorRole role) const noexcept;
    void setColor(ColorGroup group, ColorRole role, nuski::Color value) noexcept;
    void setColor(ColorRole role, nuski::Color value) noexcept;

    bool operator==(const Palette&) const = default;
};

struct ChromeStyle {
    nuski::Color normalText{};
    nuski::Color disabledText{};
    nuski::Color selectedText{};
    nuski::Color highlightBackground{};
    nuski::Color chromeBackground{};
    nuski::Color border{};
    float menuItemPaddingX = 8.0f;
    float menuItemPaddingY = 4.0f;
    float toolbarPadding = 2.0f;
    float toolbarSpacing = 2.0f;
    float toolButtonPaddingX = 7.0f;
    float toolButtonPaddingY = 4.0f;

    bool operator==(const ChromeStyle&) const = default;
};

[[nodiscard]] constexpr nuski::Color rgb(std::uint8_t r, std::uint8_t g, std::uint8_t b,
                                         std::uint8_t a = 255) noexcept
{
    return nuski::Color{r, g, b, a};
}

[[nodiscard]] nuski::Color fromHex(std::string_view hex) noexcept;
[[nodiscard]] std::string toHex(nuski::Color color);

[[nodiscard]] double relativeLuminance(nuski::Color color) noexcept;
[[nodiscard]] double contrastRatio(nuski::Color foreground, nuski::Color background) noexcept;

[[nodiscard]] Palette defaultLightPalette() noexcept;
[[nodiscard]] Palette themedPalette(const Palette& palette, bool darkMode) noexcept;
[[nodiscard]] Palette professionalPalette(const Palette& palette) noexcept;
[[nodiscard]] nuski::ThemeTokens toThemeTokens(const Palette& palette) noexcept;
[[nodiscard]] ChromeStyle chromeStyle(const Palette& palette) noexcept;

} // namespace Appearance
