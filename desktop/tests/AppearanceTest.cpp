#include "Appearance.h"
#include "TestSupport.h"

#include <algorithm>
#include <array>
#include <cstdlib>

namespace {

using Appearance::ColorGroup;
using Appearance::ColorRole;
using Appearance::Palette;

constexpr std::array<ColorGroup, 3> kGroups{
    ColorGroup::Active,
    ColorGroup::Inactive,
    ColorGroup::Disabled,
};

void checkReadablePalette(nuski::Color window, nuski::Color base, nuski::Color button)
{
    Palette palette;
    for (const auto group : kGroups) {
        palette.setColor(group, ColorRole::Window, window);
        palette.setColor(group, ColorRole::Base, base);
        palette.setColor(group, ColorRole::Button, button);
        palette.setColor(group, ColorRole::WindowText, Appearance::fromHex("#202020"));
        palette.setColor(group, ColorRole::Text, Appearance::fromHex("#202020"));
        palette.setColor(group, ColorRole::ButtonText, Appearance::fromHex("#202020"));
    }
    palette.setColor(ColorGroup::Active, ColorRole::Highlight, Appearance::fromHex("#00ffff"));

    const Palette adjusted = Appearance::professionalPalette(palette);
    for (const auto group : kGroups) {
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::WindowText), window)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::Text), base)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::ButtonText), button)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::HighlightedText),
                                        adjusted.color(group, ColorRole::Highlight))
              >= Appearance::MinimumTextContrast);
    }

    const double hoverSeparation =
        Appearance::contrastRatio(adjusted.color(ColorGroup::Active, ColorRole::Highlight), window);
    CHECK(hoverSeparation >= Appearance::MinimumHoverSeparation);
    CHECK(hoverSeparation <= Appearance::MaximumHoverSeparation);
    CHECK(adjusted.color(ColorGroup::Active, ColorRole::Highlight)
          != Appearance::fromHex("#00ffff"));

    CHECK(adjusted.color(ColorGroup::Active, ColorRole::Window) == window);
    CHECK(adjusted.color(ColorGroup::Active, ColorRole::Base) == base);
    CHECK(adjusted.color(ColorGroup::Active, ColorRole::Button) == button);
}

void checkThemeTokenContrast(const nuski::ThemeTokens& tokens)
{
    CHECK(Appearance::contrastRatio(tokens.text, tokens.surface)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.text, tokens.window)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.textSecondary, tokens.window)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.textMuted, tokens.surface)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.textDisabled, tokens.surface)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.onAccent, tokens.accent)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.onAccent, tokens.accentHover)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.onAccent, tokens.accentPressed)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.onSelection, tokens.selection)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.link, tokens.surface)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.linkHover, tokens.surface)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.onTooltip, tokens.tooltip)
          >= Appearance::MinimumTextContrast);
}

int maxChannelDelta(nuski::Color lhs, nuski::Color rhs) noexcept
{
    return std::max({std::abs(static_cast<int>(lhs.r) - static_cast<int>(rhs.r)),
                     std::abs(static_cast<int>(lhs.g) - static_cast<int>(rhs.g)),
                     std::abs(static_cast<int>(lhs.b) - static_cast<int>(rhs.b))});
}

} // namespace

TEST_CASE("Appearance: controls are readable in light and dark palettes")
{
    checkReadablePalette(Appearance::fromHex("#f5f7fa"), Appearance::fromHex("#ffffff"),
                         Appearance::fromHex("#e5e7eb"));
    checkReadablePalette(Appearance::fromHex("#191919"), Appearance::fromHex("#141414"),
                         Appearance::fromHex("#25282d"));
}

TEST_CASE("Appearance: dark theme supplies exact dark control surfaces")
{
    Palette light;
    light.setColor(ColorRole::Window, Appearance::fromHex("#f5f7fa"));
    light.setColor(ColorRole::Base, Appearance::fromHex("#ffffff"));
    light.setColor(ColorRole::Button, Appearance::fromHex("#e5e7eb"));

    const Palette dark = Appearance::themedPalette(light, true);
    CHECK(dark.color(ColorGroup::Active, ColorRole::Window) == Appearance::fromHex("#171b20"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::Base) == Appearance::fromHex("#101419"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::AlternateBase)
          == Appearance::fromHex("#1e252c"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::Button) == Appearance::fromHex("#252d35"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::WindowText) == Appearance::fromHex("#e4ebf1"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::Highlight) == Appearance::fromHex("#214b5a"));
    CHECK(dark.color(ColorGroup::Active, ColorRole::HighlightedText)
          == Appearance::fromHex("#f4fbff"));
    CHECK(Appearance::contrastRatio(dark.color(ColorGroup::Active, ColorRole::WindowText),
                                    dark.color(ColorGroup::Active, ColorRole::Window))
          >= Appearance::MinimumTextContrast);
}

TEST_CASE("Appearance: chromeStyle uses professional palette tokens")
{
    Palette palette;
    palette.setColor(ColorGroup::Active, ColorRole::Window, Appearance::fromHex("#171b20"));
    palette.setColor(ColorGroup::Active, ColorRole::Mid, Appearance::fromHex("#252d35"));
    palette.setColor(ColorGroup::Active, ColorRole::WindowText, Appearance::fromHex("#e4ebf1"));
    palette.setColor(ColorGroup::Disabled, ColorRole::WindowText, Appearance::fromHex("#aab5bf"));
    palette.setColor(ColorGroup::Active, ColorRole::HighlightedText,
                     Appearance::fromHex("#f4fbff"));
    palette.setColor(ColorGroup::Active, ColorRole::Highlight, Appearance::fromHex("#214b5a"));

    const Appearance::ChromeStyle style = Appearance::chromeStyle(palette);
    CHECK(style.chromeBackground == Appearance::fromHex("#171b20"));
    CHECK(style.border == Appearance::fromHex("#252d35"));
    CHECK(style.normalText == Appearance::fromHex("#e4ebf1"));
    CHECK(style.disabledText == Appearance::fromHex("#aab5bf"));
    CHECK(style.selectedText == Appearance::fromHex("#f4fbff"));
    CHECK(style.highlightBackground == Appearance::fromHex("#214b5a"));
    CHECK(style.menuItemPaddingX == 8.0f);
    CHECK(style.menuItemPaddingY == 4.0f);
}

TEST_CASE("Appearance: mid-gray #777777 fallback achieves true WCAG 4.5 contrast")
{
    const nuski::Color midGray = Appearance::fromHex("#777777");
    Palette palette;
    palette.setColor(ColorRole::Window, midGray);
    palette.setColor(ColorRole::Base, midGray);
    palette.setColor(ColorRole::Button, midGray);

    const Palette adjusted = Appearance::professionalPalette(palette);
    for (const auto group : kGroups) {
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::WindowText), midGray)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::Text), midGray)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::ButtonText), midGray)
              >= Appearance::MinimumTextContrast);
        CHECK(Appearance::contrastRatio(adjusted.color(group, ColorRole::PlaceholderText), midGray)
              >= Appearance::MinimumTextContrast);
    }

    const nuski::ThemeTokens tokens = Appearance::toThemeTokens(adjusted);
    checkThemeTokenContrast(tokens);
}

TEST_CASE("Appearance: shared text stays readable on black and white backgrounds")
{
    Palette palette;
    const auto black = Appearance::fromHex("#000000");
    const auto white = Appearance::fromHex("#ffffff");
    palette.setColor(ColorRole::Window, black);
    palette.setColor(ColorRole::Base, white);
    palette.setColor(ColorRole::Text, black);

    const auto tokens = Appearance::toThemeTokens(palette);
    CHECK(Appearance::contrastRatio(tokens.text, black) >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(tokens.text, white) >= Appearance::MinimumTextContrast);
}

TEST_CASE("Appearance: toThemeTokens preserves surfaces and contrast for light and dark themes")
{
    const Palette light = Appearance::themedPalette(Appearance::defaultLightPalette(), false);
    const Palette dark = Appearance::themedPalette(Appearance::defaultLightPalette(), true);

    const nuski::ThemeTokens lightTokens = Appearance::toThemeTokens(light);
    const nuski::ThemeTokens darkTokens = Appearance::toThemeTokens(dark);

    checkThemeTokenContrast(lightTokens);
    checkThemeTokenContrast(darkTokens);

    // Accent hover/pressed states stay near tokens.accent and keep >= 4.5 contrast with onAccent.
    CHECK(Appearance::contrastRatio(lightTokens.onAccent, lightTokens.accentHover)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(lightTokens.onAccent, lightTokens.accentPressed)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(darkTokens.onAccent, darkTokens.accentHover)
          >= Appearance::MinimumTextContrast);
    CHECK(Appearance::contrastRatio(darkTokens.onAccent, darkTokens.accentPressed)
          >= Appearance::MinimumTextContrast);

    CHECK(lightTokens.accentHover != lightTokens.accent);
    CHECK(lightTokens.accentPressed != lightTokens.accent);
    CHECK(darkTokens.accentHover != darkTokens.accent);
    CHECK(darkTokens.accentPressed != darkTokens.accent);
    CHECK(maxChannelDelta(lightTokens.accentHover, lightTokens.accent) <= 48);
    CHECK(maxChannelDelta(lightTokens.accentPressed, lightTokens.accent) <= 48);
    CHECK(maxChannelDelta(darkTokens.accentHover, darkTokens.accent) <= 48);
    CHECK(maxChannelDelta(darkTokens.accentPressed, darkTokens.accent) <= 48);

    CHECK(darkTokens.window == Appearance::fromHex("#171b20"));
    CHECK(darkTokens.surface == Appearance::fromHex("#101419"));
    CHECK(darkTokens.surfaceSunken == Appearance::fromHex("#1e252c"));
    CHECK(darkTokens.surfaceRaised == Appearance::fromHex("#252d35"));
    CHECK(darkTokens.selection == Appearance::fromHex("#214b5a"));
    CHECK(darkTokens.onSelection == Appearance::fromHex("#f4fbff"));
}

WHODIS_TEST_MAIN()
