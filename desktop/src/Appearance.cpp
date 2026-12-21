#include "Appearance.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace {

constexpr std::array<Appearance::ColorGroup, 3> kAllGroups{
    Appearance::ColorGroup::Active,
    Appearance::ColorGroup::Inactive,
    Appearance::ColorGroup::Disabled,
};

constexpr std::array<Appearance::ColorGroup, 2> kEnabledGroups{
    Appearance::ColorGroup::Active,
    Appearance::ColorGroup::Inactive,
};

int hexNibble(char ch) noexcept
{
    const auto byte = static_cast<unsigned char>(ch);
    if (byte >= '0' && byte <= '9') {
        return byte - '0';
    }
    if (byte >= 'a' && byte <= 'f') {
        return 10 + (byte - 'a');
    }
    if (byte >= 'A' && byte <= 'F') {
        return 10 + (byte - 'A');
    }
    return -1;
}

bool parseHexByte(std::string_view text, std::size_t offset, std::uint8_t& out) noexcept
{
    const int high = hexNibble(text[offset]);
    const int low = hexNibble(text[offset + 1]);
    if (high < 0 || low < 0) {
        return false;
    }
    out = static_cast<std::uint8_t>((high << 4) | low);
    return true;
}

double linearChannel(std::uint8_t channel) noexcept
{
    const double value = static_cast<double>(channel) / 255.0;
    return value <= 0.04045 ? value / 12.92 : std::pow((value + 0.055) / 1.055, 2.4);
}

std::uint8_t roundChannel(double value) noexcept
{
    const double clamped = std::clamp(std::round(value), 0.0, 255.0);
    return static_cast<std::uint8_t>(clamped);
}

nuski::Color blendRgb(nuski::Color foreground, nuski::Color background,
                      double foregroundWeight) noexcept
{
    const double backgroundWeight = 1.0 - foregroundWeight;
    return nuski::Color{
        roundChannel(foreground.r * foregroundWeight + background.r * backgroundWeight),
        roundChannel(foreground.g * foregroundWeight + background.g * backgroundWeight),
        roundChannel(foreground.b * foregroundWeight + background.b * backgroundWeight),
        255,
    };
}

nuski::Color higherContrast(nuski::Color first, nuski::Color second,
                            nuski::Color background) noexcept
{
    return Appearance::contrastRatio(first, background)
            >= Appearance::contrastRatio(second, background)
        ? first
        : second;
}

nuski::Color readableColor(nuski::Color preferred, nuski::Color background) noexcept
{
    if (Appearance::contrastRatio(preferred, background) >= Appearance::MinimumTextContrast) {
        return preferred;
    }

    const nuski::Color softDark = Appearance::rgb(0x11, 0x18, 0x20);
    const nuski::Color softLight = Appearance::rgb(0xf4, 0xf8, 0xfb);
    const nuski::Color softChoice = higherContrast(softDark, softLight, background);
    if (Appearance::contrastRatio(softChoice, background) >= Appearance::MinimumTextContrast) {
        return softChoice;
    }

    const nuski::Color pureBlack = Appearance::rgb(0x00, 0x00, 0x00);
    const nuski::Color pureWhite = Appearance::rgb(0xff, 0xff, 0xff);
    return higherContrast(pureBlack, pureWhite, background);
}

nuski::Color readableOnTwo(nuski::Color preferred, nuski::Color firstBg,
                           nuski::Color secondBg) noexcept
{
    const std::array backgrounds{firstBg, secondBg};
    return nuski::ensureContrastOnAll(preferred, backgrounds, Appearance::MinimumTextContrast);
}

nuski::Color mutedReadableColor(nuski::Color foreground, nuski::Color background) noexcept
{
    for (int step = 0; step <= 23; ++step) {
        const double weight = std::min(1.0, 0.55 + static_cast<double>(step) * 0.02);
        const nuski::Color candidate = blendRgb(foreground, background, weight);
        if (Appearance::contrastRatio(candidate, background) >= Appearance::MinimumTextContrast) {
            return candidate;
        }
    }
    return foreground;
}

nuski::Color accentStateColor(nuski::Color accent, nuski::Color tint, double accentWeight,
                              nuski::Color onAccent) noexcept
{
    const nuski::Color candidate = blendRgb(accent, tint, accentWeight);
    if (Appearance::contrastRatio(onAccent, candidate) >= Appearance::MinimumTextContrast) {
        return candidate;
    }
    const nuski::Color opposite =
        tint.r == 0 ? Appearance::rgb(255, 255, 255) : Appearance::rgb(0, 0, 0);
    const nuski::Color alternate = blendRgb(accent, opposite, accentWeight);
    if (Appearance::contrastRatio(onAccent, alternate) >= Appearance::MinimumTextContrast) {
        return alternate;
    }
    return accent;
}

void setRoleAllGroups(Appearance::Palette& palette, Appearance::ColorRole role,
                      nuski::Color value) noexcept
{
    for (const auto group : kAllGroups) {
        palette.setColor(group, role, value);
    }
}

void populateDefaultLightColors(Appearance::Palette& palette) noexcept
{
    setRoleAllGroups(palette, Appearance::ColorRole::Window, Appearance::rgb(0xf5, 0xf7, 0xfa));
    setRoleAllGroups(palette, Appearance::ColorRole::WindowText, Appearance::rgb(0x1d, 0x27, 0x31));
    setRoleAllGroups(palette, Appearance::ColorRole::Base, Appearance::rgb(0xff, 0xff, 0xff));
    setRoleAllGroups(palette, Appearance::ColorRole::AlternateBase,
                     Appearance::rgb(0xee, 0xf2, 0xf6));
    setRoleAllGroups(palette, Appearance::ColorRole::Text, Appearance::rgb(0x1d, 0x27, 0x31));
    setRoleAllGroups(palette, Appearance::ColorRole::PlaceholderText,
                     Appearance::rgb(0x66, 0x73, 0x7f));
    setRoleAllGroups(palette, Appearance::ColorRole::Button, Appearance::rgb(0xe5, 0xe7, 0xeb));
    setRoleAllGroups(palette, Appearance::ColorRole::ButtonText, Appearance::rgb(0x1d, 0x27, 0x31));
    setRoleAllGroups(palette, Appearance::ColorRole::BrightText, Appearance::rgb(0xff, 0xff, 0xff));
    setRoleAllGroups(palette, Appearance::ColorRole::ToolTipBase,
                     Appearance::rgb(0x1f, 0x29, 0x33));
    setRoleAllGroups(palette, Appearance::ColorRole::ToolTipText,
                     Appearance::rgb(0xf4, 0xf8, 0xfb));
    setRoleAllGroups(palette, Appearance::ColorRole::Highlight, Appearance::rgb(0xc9, 0xe7, 0xf0));
    setRoleAllGroups(palette, Appearance::ColorRole::HighlightedText,
                     Appearance::rgb(0x14, 0x24, 0x2b));
    setRoleAllGroups(palette, Appearance::ColorRole::Link, Appearance::rgb(0x00, 0x6f, 0x91));
    setRoleAllGroups(palette, Appearance::ColorRole::LinkVisited,
                     Appearance::rgb(0x5d, 0x50, 0xa0));
    setRoleAllGroups(palette, Appearance::ColorRole::Light, Appearance::rgb(0xff, 0xff, 0xff));
    setRoleAllGroups(palette, Appearance::ColorRole::Midlight, Appearance::rgb(0xe8, 0xed, 0xf2));
    setRoleAllGroups(palette, Appearance::ColorRole::Mid, Appearance::rgb(0xc8, 0xd1, 0xda));
    setRoleAllGroups(palette, Appearance::ColorRole::Dark, Appearance::rgb(0x9a, 0xa6, 0xb2));
    setRoleAllGroups(palette, Appearance::ColorRole::Shadow, Appearance::rgb(0x00, 0x00, 0x00));
}

} // namespace

namespace Appearance {

Palette::Palette() noexcept
{
    populateDefaultLightColors(*this);
}

nuski::Color Palette::color(ColorGroup group, ColorRole role) const noexcept
{
    return colors[static_cast<std::size_t>(group)][static_cast<std::size_t>(role)];
}

nuski::Color Palette::color(ColorRole role) const noexcept
{
    return color(ColorGroup::Active, role);
}

void Palette::setColor(ColorGroup group, ColorRole role, nuski::Color value) noexcept
{
    colors[static_cast<std::size_t>(group)][static_cast<std::size_t>(role)] = value;
}

void Palette::setColor(ColorRole role, nuski::Color value) noexcept
{
    setRoleAllGroups(*this, role, value);
}

nuski::Color fromHex(std::string_view hex) noexcept
{
    if (!hex.empty() && hex.front() == '#') {
        hex.remove_prefix(1);
    }
    if (hex.size() != 6 && hex.size() != 8) {
        return {};
    }
    std::uint8_t r = 0;
    std::uint8_t g = 0;
    std::uint8_t b = 0;
    std::uint8_t a = 255;
    if (!parseHexByte(hex, 0, r) || !parseHexByte(hex, 2, g) || !parseHexByte(hex, 4, b)) {
        return {};
    }
    if (hex.size() == 8 && !parseHexByte(hex, 6, a)) {
        return {};
    }
    return rgb(r, g, b, a);
}

std::string toHex(nuski::Color color)
{
    char buffer[8] = {};
    std::snprintf(buffer, sizeof(buffer), "#%02x%02x%02x", color.r, color.g, color.b);
    return std::string(buffer);
}

double relativeLuminance(nuski::Color color) noexcept
{
    return 0.2126 * linearChannel(color.r)
        + 0.7152 * linearChannel(color.g)
        + 0.0722 * linearChannel(color.b);
}

double contrastRatio(nuski::Color foreground, nuski::Color background) noexcept
{
    const double foregroundLuminance = Appearance::relativeLuminance(foreground);
    const double backgroundLuminance = Appearance::relativeLuminance(background);
    const double lighter = std::max(foregroundLuminance, backgroundLuminance);
    const double darker = std::min(foregroundLuminance, backgroundLuminance);
    return (lighter + 0.05) / (darker + 0.05);
}

Palette defaultLightPalette() noexcept
{
    return Palette{};
}

Palette themedPalette(const Palette& palette, bool darkMode) noexcept
{
    if (!darkMode) {
        return professionalPalette(palette);
    }

    Palette dark = palette;
    setRoleAllGroups(dark, ColorRole::Window, fromHex("#171b20"));
    setRoleAllGroups(dark, ColorRole::Base, fromHex("#101419"));
    setRoleAllGroups(dark, ColorRole::AlternateBase, fromHex("#1e252c"));
    setRoleAllGroups(dark, ColorRole::Button, fromHex("#252d35"));
    setRoleAllGroups(dark, ColorRole::ToolTipBase, fromHex("#252d35"));
    setRoleAllGroups(dark, ColorRole::ToolTipText, fromHex("#f4f8fb"));
    setRoleAllGroups(dark, ColorRole::BrightText, fromHex("#ffffff"));
    setRoleAllGroups(dark, ColorRole::Light, fromHex("#39444e"));
    setRoleAllGroups(dark, ColorRole::Midlight, fromHex("#303942"));
    setRoleAllGroups(dark, ColorRole::Mid, fromHex("#252d35"));
    setRoleAllGroups(dark, ColorRole::Dark, fromHex("#101419"));
    setRoleAllGroups(dark, ColorRole::Shadow, fromHex("#080a0c"));
    return professionalPalette(dark);
}

Palette professionalPalette(const Palette& palette) noexcept
{
    Palette adjusted = palette;
    const nuski::Color window = palette.color(ColorGroup::Active, ColorRole::Window);
    const nuski::Color base = palette.color(ColorGroup::Active, ColorRole::Base);
    const nuski::Color button = palette.color(ColorGroup::Active, ColorRole::Button);
    const bool dark = Appearance::relativeLuminance(window) < 0.35;

    const nuski::Color preferredText = fromHex(dark ? "#e4ebf1" : "#1d2731");
    const nuski::Color preferredMuted = fromHex(dark ? "#aab5bf" : "#596673");
    const nuski::Color preferredPlaceholder = fromHex(dark ? "#9ba8b4" : "#66737f");
    const nuski::Color highlight = fromHex(dark ? "#214b5a" : "#c9e7f0");
    const nuski::Color preferredHighlightedText = fromHex(dark ? "#f4fbff" : "#14242b");
    const nuski::Color link = fromHex(dark ? "#55c2e6" : "#006f91");
    const nuski::Color visitedLink = fromHex(dark ? "#9aa7ef" : "#5d50a0");

    const nuski::Color windowText = readableColor(preferredText, window);
    const nuski::Color text = readableColor(preferredText, base);
    const nuski::Color buttonText = readableColor(preferredText, button);
    const nuski::Color placeholderText = readableColor(preferredPlaceholder, base);
    const nuski::Color highlightedText = readableColor(preferredHighlightedText, highlight);

    for (const auto group : kEnabledGroups) {
        adjusted.setColor(group, ColorRole::WindowText, windowText);
        adjusted.setColor(group, ColorRole::Text, text);
        adjusted.setColor(group, ColorRole::ButtonText, buttonText);
        adjusted.setColor(group, ColorRole::PlaceholderText, placeholderText);
        adjusted.setColor(group, ColorRole::Highlight, highlight);
        adjusted.setColor(group, ColorRole::HighlightedText, highlightedText);
        adjusted.setColor(group, ColorRole::Link, link);
        adjusted.setColor(group, ColorRole::LinkVisited, visitedLink);
    }

    adjusted.setColor(ColorGroup::Disabled, ColorRole::WindowText,
                      mutedReadableColor(readableColor(preferredMuted, window), window));
    adjusted.setColor(ColorGroup::Disabled, ColorRole::Text,
                      mutedReadableColor(readableColor(preferredMuted, base), base));
    adjusted.setColor(ColorGroup::Disabled, ColorRole::ButtonText,
                      mutedReadableColor(readableColor(preferredMuted, button), button));
    adjusted.setColor(ColorGroup::Disabled, ColorRole::PlaceholderText,
                      mutedReadableColor(readableColor(preferredMuted, base), base));
    adjusted.setColor(ColorGroup::Disabled, ColorRole::Highlight, highlight);
    adjusted.setColor(ColorGroup::Disabled, ColorRole::HighlightedText, highlightedText);
    return adjusted;
}

nuski::ThemeTokens toThemeTokens(const Palette& palette) noexcept
{
    const nuski::Color window = palette.color(ColorGroup::Active, ColorRole::Window);
    const bool dark = Appearance::relativeLuminance(window) < 0.35;
    nuski::ThemeTokens tokens =
        nuski::themeTokens(dark ? nuski::Theme::Midnight : nuski::Theme::Daylight);

    tokens.window = window;
    tokens.surface = palette.color(ColorGroup::Active, ColorRole::Base);
    tokens.surfaceRaised = palette.color(ColorGroup::Active, ColorRole::Button);
    tokens.surfaceSunken = palette.color(ColorGroup::Active, ColorRole::AlternateBase);
    tokens.surfaceHover = blendRgb(palette.color(ColorGroup::Active, ColorRole::Highlight),
                                   tokens.surfaceRaised, dark ? 0.35 : 0.45);
    tokens.surfacePressed = palette.color(ColorGroup::Active, ColorRole::Highlight);

    tokens.text = readableOnTwo(palette.color(ColorGroup::Active, ColorRole::Text),
                                tokens.surface, tokens.window);
    tokens.textSecondary = readableColor(palette.color(ColorGroup::Disabled, ColorRole::WindowText),
                                         tokens.window);
    tokens.textMuted = readableColor(palette.color(ColorGroup::Active, ColorRole::PlaceholderText),
                                     tokens.surface);
    tokens.textDisabled = readableColor(palette.color(ColorGroup::Disabled, ColorRole::Text),
                                        tokens.surface);

    tokens.border = palette.color(ColorGroup::Active, ColorRole::Mid);
    tokens.borderStrong = palette.color(ColorGroup::Active,
                                        dark ? ColorRole::Light : ColorRole::Dark);
    tokens.divider = palette.color(ColorGroup::Active, ColorRole::Mid);

    tokens.accent = palette.color(ColorGroup::Active, ColorRole::Highlight);
    tokens.onAccent = readableColor(palette.color(ColorGroup::Active, ColorRole::HighlightedText),
                                    tokens.accent);
    tokens.accentHover =
        accentStateColor(tokens.accent, dark ? rgb(255, 255, 255) : rgb(0, 0, 0), 0.88,
                         tokens.onAccent);
    tokens.accentPressed =
        accentStateColor(tokens.accent, rgb(0, 0, 0), 0.84, tokens.onAccent);
    tokens.focusRing = palette.color(ColorGroup::Active, ColorRole::Link);

    tokens.selection = palette.color(ColorGroup::Active, ColorRole::Highlight);
    tokens.onSelection = readableColor(
        palette.color(ColorGroup::Active, ColorRole::HighlightedText), tokens.selection);

    tokens.link = readableColor(palette.color(ColorGroup::Active, ColorRole::Link), tokens.surface);
    tokens.linkHover = readableColor(
        blendRgb(tokens.link, dark ? rgb(255, 255, 255) : rgb(0, 0, 0), 0.82), tokens.surface);

    tokens.tooltip = palette.color(ColorGroup::Active, ColorRole::ToolTipBase);
    tokens.onTooltip = readableColor(palette.color(ColorGroup::Active, ColorRole::ToolTipText),
                                     tokens.tooltip);
    tokens.onSuccess = readableColor(tokens.onSuccess, tokens.success);
    tokens.onWarning = readableColor(tokens.onWarning, tokens.warning);
    tokens.onDanger = readableColor(tokens.onDanger, tokens.danger);
    tokens.onInfo = readableColor(tokens.onInfo, tokens.info);

    tokens.scrim = rgb(0, 0, 0, dark ? 160 : 110);
    tokens.shadow = palette.color(ColorGroup::Active, ColorRole::Shadow);
    return tokens;
}

ChromeStyle chromeStyle(const Palette& palette) noexcept
{
    ChromeStyle style;
    style.normalText = palette.color(ColorGroup::Active, ColorRole::WindowText);
    style.disabledText = palette.color(ColorGroup::Disabled, ColorRole::WindowText);
    style.selectedText = palette.color(ColorGroup::Active, ColorRole::HighlightedText);
    style.highlightBackground = palette.color(ColorGroup::Active, ColorRole::Highlight);
    style.chromeBackground = palette.color(ColorGroup::Active, ColorRole::Window);
    style.border = palette.color(ColorGroup::Active, ColorRole::Mid);
    return style;
}

} // namespace Appearance
