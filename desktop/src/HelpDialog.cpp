#include "HelpDialog.h"

#include "EmbeddedResources.h"
#include "JsonUtil.h"
#include "SettingsStore.h"

#include <algorithm>
#include <cmath>
#include <exception>
#include <iterator>
#include <optional>
#include <utility>

using nuski::ui::Align;
using nuski::ui::Button;
using nuski::ui::ButtonVariant;
using nuski::ui::Direction;
using nuski::ui::FlexBox;
using nuski::ui::Justify;
using nuski::ui::Label;
using nuski::ui::LineEdit;
using nuski::ui::RichText;
using nuski::ui::ScrollArea;
using nuski::ui::SemanticRole;
using nuski::ui::Splitter;
using nuski::ui::TextSpan;
using nuski::ui::UiContext;
using nuski::window::Key;
using nuski::window::KeyEvent;
using nuski::window::ModCtrl;
using nuski::window::ModSuper;

namespace {

constexpr std::string_view kGeometryKey = "help/geometry";
constexpr std::string_view kTopicKey = "help/topic";
constexpr std::string_view kDefaultTopic = "overview";
constexpr std::string_view kCatalogError = "The bundled help catalog could not be opened.";

struct Geometry {
    std::uint32_t width = HelpWindow::defaultWidth;
    std::uint32_t height = HelpWindow::defaultHeight;
};

class HelpSearchEdit final : public LineEdit {
public:
    using LineEdit::LineEdit;

    void paint(nuski::gfx::Painter& painter, UiContext& context) override
    {
        const nuski::Color original = context.theme.textMuted;
        const bool adjust = nuski::contrast(original, context.theme.surfaceSunken) < 4.5;
        if (adjust)
            context.theme.textMuted = nuski::ensureContrast(original, context.theme.surfaceSunken);
        LineEdit::paint(painter, context);
        if (adjust)
            context.theme.textMuted = original;
    }
};

std::optional<double> jsonNumber(const nuski::core::JsonValue& value)
{
    if (const auto* integer = value.getIf<std::int64_t>())
        return static_cast<double>(*integer);
    if (const auto* number = value.getIf<double>())
        return *number;
    return std::nullopt;
}

std::optional<std::uint32_t> geometryDimension(const nuski::core::JsonValue& value)
{
    const auto number = jsonNumber(value);
    if (!number || !std::isfinite(*number) || *number < 240 || *number > 16384)
        return std::nullopt;
    return static_cast<std::uint32_t>(std::lround(*number));
}

Geometry loadGeometry()
{
    Geometry geometry;
    const auto stored = SettingsStore().getValue(kGeometryKey);
    const auto* array = stored ? JsonUtil::asArray(*stored) : nullptr;
    if (!array || array->size() < 2)
        return geometry;
    const auto width = geometryDimension((*array)[0]);
    const auto height = geometryDimension((*array)[1]);
    if (width)
        geometry.width = *width;
    if (height)
        geometry.height = *height;
    return geometry;
}

std::string_view trimAsciiView(std::string_view text)
{
    while (!text.empty() && JsonUtil::isAsciiSpace(text.front()))
        text.remove_prefix(1);
    while (!text.empty() && JsonUtil::isAsciiSpace(text.back()))
        text.remove_suffix(1);
    return text;
}

std::string lowerAscii(std::string_view text)
{
    return JsonUtil::toLowerAscii(text);
}

bool containsIgnoreCase(std::string_view haystack, std::string_view needle)
{
    return lowerAscii(haystack).find(lowerAscii(needle)) != std::string::npos;
}

enum class InlineKind { Bold, Code, Link };

struct InlineToken {
    InlineKind kind;
    std::string_view text;
    std::string_view extra;
    std::size_t end = 0;
};

bool startsAt(std::string_view text, std::size_t pos, std::string_view prefix)
{
    return text.substr(pos).starts_with(prefix);
}

std::optional<InlineToken> pairedTokenAt(std::string_view text, std::size_t pos,
                                         std::string_view delimiter, InlineKind kind)
{
    if (!startsAt(text, pos, delimiter))
        return std::nullopt;
    const std::size_t begin = pos + delimiter.size();
    const std::size_t close = text.find(delimiter, begin);
    if (close == std::string_view::npos || close == begin)
        return std::nullopt;
    return InlineToken{kind, text.substr(begin, close - begin), {}, close + delimiter.size()};
}

std::optional<InlineToken> linkTokenAt(std::string_view text, std::size_t pos)
{
    if (pos >= text.size() || text[pos] != '[')
        return std::nullopt;
    const std::size_t labelEnd = text.find("](", pos + 1);
    if (labelEnd == std::string_view::npos)
        return std::nullopt;
    const std::string_view label = text.substr(pos + 1, labelEnd - pos - 1);
    if (label.find_first_of("[]") != std::string_view::npos)
        return std::nullopt;
    const std::size_t urlBegin = labelEnd + 2;
    const std::size_t urlEnd = text.find(')', urlBegin);
    if (urlEnd == std::string_view::npos)
        return std::nullopt;
    return InlineToken{InlineKind::Link, label, text.substr(urlBegin, urlEnd - urlBegin), urlEnd + 1};
}

std::optional<InlineToken> inlineTokenAt(std::string_view text, std::size_t pos)
{
    if (auto token = pairedTokenAt(text, pos, "**", InlineKind::Bold))
        return token;
    if (auto token = pairedTokenAt(text, pos, "`", InlineKind::Code))
        return token;
    return linkTokenAt(text, pos);
}

bool samePlainStyle(const TextSpan& span, bool bold, bool code)
{
    return !span.onClick && !span.underline && span.bold == bold && span.code == code;
}

void appendStyledSpan(std::vector<TextSpan>& spans, std::string_view text, bool bold, bool code)
{
    if (text.empty())
        return;
    if (!spans.empty() && samePlainStyle(spans.back(), bold, code)) {
        spans.back().text.append(text);
        return;
    }
    TextSpan span;
    span.text = std::string(text);
    span.bold = bold;
    span.code = code;
    spans.push_back(std::move(span));
}

bool openableHttpsUrl(std::string_view url)
{
    return ExternalLinks::canonicalHttpsUrl(url).has_value();
}

void appendLinkSpan(std::vector<TextSpan>& spans, std::string_view label, std::string_view url,
                    const HelpDialog::LinkOpenHandler& openHttpsLink)
{
    TextSpan span;
    span.text = std::string(label);
    if (openHttpsLink && openableHttpsUrl(url)) {
        const std::string target(url);
        span.underline = true;
        span.onClick = [target, openHttpsLink] { openHttpsLink(target); };
    }
    spans.push_back(std::move(span));
}

void parseInlineInto(std::string_view text, std::vector<TextSpan>& spans,
                     const HelpDialog::LinkOpenHandler& openHttpsLink, bool bold)
{
    std::string plain;
    std::size_t pos = 0;
    const auto flushPlain = [&] {
        appendStyledSpan(spans, plain, bold, false);
        plain.clear();
    };

    while (pos < text.size()) {
        const auto token = inlineTokenAt(text, pos);
        if (!token) {
            plain.push_back(text[pos]);
            ++pos;
            continue;
        }
        flushPlain();
        if (token->kind == InlineKind::Bold) {
            parseInlineInto(token->text, spans, openHttpsLink, true);
        } else if (token->kind == InlineKind::Code) {
            appendStyledSpan(spans, token->text, bold, true);
        } else {
            appendLinkSpan(spans, token->text, token->extra, openHttpsLink);
        }
        pos = token->end;
    }
    flushPlain();
}

enum class BlockKind { None, Paragraph, Heading, Bullet, Code };

struct LineShape {
    bool blank = false;
    int heading = 0;
    bool bullet = false;
    std::string_view content;
};

LineShape classifyLine(std::string_view line)
{
    LineShape shape;
    shape.content = trimAsciiView(line);
    shape.blank = shape.content.empty();
    if (shape.blank)
        return shape;

    std::size_t hashes = 0;
    while (hashes < shape.content.size() && shape.content[hashes] == '#')
        ++hashes;
    if (hashes >= 1 && hashes <= 3 && hashes + 1 < shape.content.size()
        && shape.content[hashes] == ' ') {
        shape.heading = static_cast<int>(hashes);
        shape.content.remove_prefix(hashes + 1);
        return shape;
    }

    if (shape.content.size() > 2 && (shape.content[0] == '-' || shape.content[0] == '*')
        && shape.content[1] == ' ') {
        shape.bullet = true;
        shape.content.remove_prefix(2);
    }
    return shape;
}

std::vector<std::string_view> splitLines(std::string_view markdown)
{
    std::vector<std::string_view> lines;
    std::size_t begin = 0;
    while (begin <= markdown.size()) {
        const std::size_t end = markdown.find('\n', begin);
        if (end == std::string_view::npos) {
            lines.push_back(markdown.substr(begin));
            break;
        }
        lines.push_back(markdown.substr(begin, end - begin));
        begin = end + 1;
    }
    return lines;
}

void prependSeparator(std::vector<TextSpan>& block, std::string_view separator)
{
    if (separator.empty())
        return;
    TextSpan span;
    span.text = std::string(separator);
    block.insert(block.begin(), std::move(span));
}

void appendBlock(std::vector<TextSpan>& output, std::vector<TextSpan> block, BlockKind kind,
                 BlockKind& previous, bool& hasOutput)
{
    std::string_view separator;
    if (hasOutput) {
        const bool continuesLines = kind == previous && (kind == BlockKind::Bullet || kind == BlockKind::Code);
        separator = continuesLines ? "\n" : "\n\n";
    }
    prependSeparator(block, separator);
    std::move(block.begin(), block.end(), std::back_inserter(output));
    previous = kind;
    hasOutput = true;
}

void appendParagraph(std::vector<TextSpan>& output, std::string& paragraph,
                     const HelpDialog::LinkOpenHandler& openHttpsLink, BlockKind& previous,
                     bool& hasOutput)
{
    if (paragraph.empty())
        return;
    std::vector<TextSpan> block;
    parseInlineInto(paragraph, block, openHttpsLink, false);
    appendBlock(output, std::move(block), BlockKind::Paragraph, previous, hasOutput);
    paragraph.clear();
}

void appendHeading(std::vector<TextSpan>& output, std::string_view text,
                   const HelpDialog::LinkOpenHandler& openHttpsLink, BlockKind& previous,
                   bool& hasOutput)
{
    std::vector<TextSpan> block;
    parseInlineInto(text, block, openHttpsLink, true);
    for (auto& span : block)
        span.bold = true;
    appendBlock(output, std::move(block), BlockKind::Heading, previous, hasOutput);
}

void appendBullet(std::vector<TextSpan>& output, std::string_view text,
                  const HelpDialog::LinkOpenHandler& openHttpsLink, BlockKind& previous,
                  bool& hasOutput)
{
    std::vector<TextSpan> block;
    appendStyledSpan(block, "• ", false, false);
    parseInlineInto(text, block, openHttpsLink, false);
    appendBlock(output, std::move(block), BlockKind::Bullet, previous, hasOutput);
}

void appendCodeLine(std::vector<TextSpan>& output, std::string_view line, BlockKind& previous,
                    bool& hasOutput)
{
    std::vector<TextSpan> block;
    appendStyledSpan(block, line, false, true);
    appendBlock(output, std::move(block), BlockKind::Code, previous, hasOutput);
}

bool isFence(std::string_view line)
{
    return JsonUtil::trimAscii(line).starts_with("```");
}

void appendParagraphText(std::string& paragraph, std::string_view text)
{
    if (!paragraph.empty())
        paragraph.push_back(' ');
    paragraph.append(text);
}

bool handleStructuredLine(std::string_view line, std::vector<TextSpan>& output,
                          std::string& paragraph,
                          const HelpDialog::LinkOpenHandler& openHttpsLink,
                          BlockKind& previous, bool& hasOutput)
{
    const LineShape shape = classifyLine(line);
    if (shape.blank || (!shape.heading && !shape.bullet))
        return false;
    appendParagraph(output, paragraph, openHttpsLink, previous, hasOutput);
    if (shape.heading)
        appendHeading(output, shape.content, openHttpsLink, previous, hasOutput);
    else
        appendBullet(output, shape.content, openHttpsLink, previous, hasOutput);
    return true;
}

std::string trimmedNeedle(std::string_view text)
{
    return JsonUtil::trimAscii(text);
}

} // namespace

HelpDialog::HelpDialog()
    : FlexBox(Direction::Column, 8, 12)
{
    semanticId = "helpDialog";
    accessibleName = "Whodis Help";
    role = SemanticRole::Dialog;
    buildLayout();

    const bool loaded = loadTopics();
    rebuildTopicRows();
    if (loaded) {
        restoreSelection();
    } else {
        showPlainMessage(std::string(kCatalogError));
    }
}

void HelpDialog::buildLayout()
{
    auto& searchRow = emplace<FlexBox>(Direction::Row, 8);
    searchRow.flexShrink = 0;
    searchRow.align = Align::Center;
    auto& searchLabel = searchRow.emplace<Label>("Search:");
    searchLabel.semanticId = "helpSearchLabel";

    search_ = &searchRow.emplace<HelpSearchEdit>();
    search_->semanticId = "helpSearch";
    search_->accessibleName = "Search Whodis help";
    search_->placeholder = "Search help topics";
    search_->clearable = true;
    search_->flexGrow = 1;

    auto topicsOwner = std::make_unique<DataGridView>(
        std::vector<DataGridView::ColumnConfig>{{"", 1, 210, 56, false}});
    topics_ = topicsOwner.get();
    topics_->semanticId = "helpTopics";
    topics_->accessibleName = "Help topics";
    topics_->horizontalPolicy = ScrollArea::ScrollPolicy::Never;
    topics_->setSelectionMode(DataGridView::SelectionMode::RowsSingle);

    auto scrollOwner = std::make_unique<ScrollArea>();
    contentScroll_ = scrollOwner.get();
    contentScroll_->semanticId = "helpContentScroll";
    contentScroll_->accessibleName = "Help topic content scroll area";
    contentScroll_->horizontalPolicy = ScrollArea::ScrollPolicy::Never;
    auto contentPanel = std::make_unique<FlexBox>(Direction::Column, 0, 12);
    content_ = &contentPanel->emplace<RichText>();
    content_->semanticId = "helpContent";
    content_->accessibleName = "Help topic content";
    content_->flexGrow = 1;
    contentScroll_->add(std::move(contentPanel));

    auto& splitter = emplace<Splitter>(std::move(topicsOwner), std::move(scrollOwner),
                                       Direction::Row, 220.f / 860.f);
    splitter.semanticId = "helpSplitter";
    splitter.accessibleName = "Help topics and content";
    splitter.flexGrow = 1;

    auto& buttonRow = emplace<FlexBox>(Direction::Row, 0);
    buttonRow.flexShrink = 0;
    buttonRow.justify = Justify::End;
    closeButton_ = &buttonRow.emplace<Button>("Close", ButtonVariant::Tonal);
    closeButton_->semanticId = "helpClose";
    closeButton_->preferred = {96, 32};
    closeButton_->flexShrink = 0;

    keep(search_->changed.connect(nuski::WeakRef(*this),
                                  [](HelpDialog& self, const std::string& text) {
                                      self.filterTopics(text);
                                  }));
    keep(topics_->selectionChanged.connect(nuski::WeakRef(*this), [](HelpDialog& self) {
        if (!self.rebuildingRows_)
            self.showSelectedTopic();
    }));
    keep(closeButton_->clicked.connect(nuski::WeakRef(*this), [](HelpDialog& self) {
        self.closeRequested.emit();
    }));
}

int HelpDialog::topicCount() const
{
    return static_cast<int>(catalog_.size());
}

std::size_t HelpDialog::currentCatalogIndex() const
{
    for (std::size_t index = 0; index < catalog_.size(); ++index) {
        if (catalog_[index].id == selectedTopicId_)
            return index;
    }
    return noTopic;
}

std::string HelpDialog::currentTitle() const
{
    const std::size_t index = currentCatalogIndex();
    return index == noTopic ? std::string{} : catalog_[index].title;
}

std::string HelpDialog::currentTopicId() const
{
    const std::size_t index = currentCatalogIndex();
    return index == noTopic ? std::string{} : catalog_[index].id;
}

void HelpDialog::setSearchText(std::string text)
{
    if (search_->text() == text) {
        filterTopics(text);
        return;
    }
    search_->setText(std::move(text));
}

std::string HelpDialog::contentPlainText() const
{
    return plainContent_;
}

void HelpDialog::arrange(nuski::gfx::RectF box)
{
    FlexBox::arrange(box);
    topics_->setColumnWidth(0, std::max(56.0f, topics_->bounds.width - 10.0f));
    if (!shortcutsInstalled_ && contextPtr())
        installShortcuts(*contextPtr());
}

bool HelpDialog::onKey(const KeyEvent& event, UiContext& context)
{
    const bool command = (event.mods & (ModCtrl | ModSuper)) != 0;
    if (event.pressed && command && event.key == Key::F) {
        context.focus(search_);
        return true;
    }
    return false;
}

void HelpDialog::installShortcuts(UiContext& context)
{
    shortcutsInstalled_ = true;
    const nuski::WeakRef weak(*this);
    const auto focus = [weak] {
        weak.invoke([](HelpDialog& self) { self.focusSearch(); });
    };
    context.shortcut(Key::F, ModCtrl, focus);
    context.shortcut(Key::F, ModSuper, focus);
}

void HelpDialog::focusSearch()
{
    if (auto* context = contextPtr())
        context->focus(search_);
}

bool HelpDialog::loadTopics()
{
    const auto catalogText = WhodisResources::helpFile("catalog.json");
    if (!catalogText)
        return false;
    const auto document = JsonUtil::parseObject(*catalogText);
    if (!document)
        return false;
    const auto* topics = JsonUtil::getArray(*document, "topics");
    if (!topics)
        return false;

    for (const auto& value : *topics) {
        const auto* object = JsonUtil::asObject(value);
        if (!object)
            continue;
        const auto file = JsonUtil::getString(*object, "file");
        const auto body = file ? WhodisResources::helpFile(*file) : std::nullopt;
        Topic topic{JsonUtil::getStringOr(*object, "id"), JsonUtil::getStringOr(*object, "title"),
                    JsonUtil::getStringOr(*object, "summary"), body ? std::string(*body) : std::string{}};
        if (topic.id.empty() || topic.title.empty() || topic.body.empty())
            continue;
        catalog_.push_back(std::move(topic));
    }
    return true;
}

void HelpDialog::restoreSelection()
{
    const std::string wanted = SettingsStore().getString(kTopicKey, kDefaultTopic);
    std::size_t row = visibleRowForTopic(wanted);
    if (row == noTopic && !visibleTopics_.empty())
        row = 0;
    if (row != noTopic)
        selectVisibleRow(row);
}

std::size_t HelpDialog::visibleRowForTopic(std::string_view id) const
{
    for (std::size_t row = 0; row < visibleTopics_.size(); ++row) {
        if (catalog_[visibleTopics_[row]].id == id)
            return row;
    }
    return noTopic;
}

bool HelpDialog::topicMatches(const Topic& topic, std::string_view needle) const
{
    return needle.empty() || containsIgnoreCase(topic.title, needle)
        || containsIgnoreCase(topic.summary, needle) || containsIgnoreCase(topic.body, needle);
}

void HelpDialog::rebuildTopicRows()
{
    visibleTopics_.clear();
    std::vector<DataGridView::Row> rows;
    for (std::size_t index = 0; index < catalog_.size(); ++index) {
        const Topic& topic = catalog_[index];
        if (!topicMatches(topic, needle_))
            continue;
        DataGridView::Cell cell{topic.title};
        cell.tooltip = topic.summary;
        rows.push_back(DataGridView::Row{{std::move(cell)}});
        visibleTopics_.push_back(index);
    }

    rebuildingRows_ = true;
    topics_->setRows(std::move(rows));
    rebuildingRows_ = false;
}

void HelpDialog::filterTopics(const std::string& text)
{
    const std::string selectedId = currentTopicId();
    needle_ = trimmedNeedle(text);
    if (catalog_.empty())
        return;
    rebuildTopicRows();

    if (visibleTopics_.empty()) {
        showPlainMessage("No help topics match “" + needle_ + "”.");
        return;
    }

    std::size_t row = visibleRowForTopic(selectedId);
    if (row == noTopic)
        row = 0;
    selectVisibleRow(row);
}

void HelpDialog::selectVisibleRow(std::size_t row)
{
    if (row < visibleTopics_.size())
        topics_->selectRow(row);
}

void HelpDialog::showSelectedTopic()
{
    if (!topics_ || topics_->currentRow() == DataGridView::none
        || topics_->currentRow() >= visibleTopics_.size())
        return;
    const std::size_t index = visibleTopics_[topics_->currentRow()];
    const Topic& topic = catalog_[index];
    selectedTopicId_ = topic.id;
    const nuski::WeakRef weak(*this);
    auto openLink = [weak](std::string_view url) {
        weak.invoke([&](HelpDialog& self) { self.openLink(url); });
    };
    setContentSpans(markdownToTextSpans(topic.body, std::move(openLink)));
    contentScroll_->scrollTo(0);
}

void HelpDialog::setContentSpans(std::vector<TextSpan> spans)
{
    plainContent_.clear();
    for (const auto& span : spans)
        plainContent_.append(span.text);
    content_->setSpans(std::move(spans));
    content_->accessibleName = "Help topic content";
}

void HelpDialog::showPlainMessage(std::string text)
{
    TextSpan span;
    span.text = std::move(text);
    setContentSpans({std::move(span)});
    contentScroll_->scrollTo(0);
}

ExternalLinks::HostContext HelpDialog::hostContext()
{
    ExternalLinks::HostContext host;
    host.overlays = nuski::ui::OverlayStack::ancestor(*this);
    host.ui = contextPtr();
    return host;
}

void HelpDialog::openLink(std::string_view url)
{
    ExternalLinks::open(url, hostContext());
}

void HelpDialog::saveState()
{
    const Geometry fallback = loadGeometry();
    const auto width = bounds.width >= 1.f ? static_cast<std::uint32_t>(std::lround(bounds.width))
                                           : fallback.width;
    const auto height = bounds.height >= 1.f ? static_cast<std::uint32_t>(std::lround(bounds.height))
                                             : fallback.height;
    saveState(width, height);
}

void HelpDialog::saveState(std::uint32_t width, std::uint32_t height)
{
    SettingsStore settings;
    nuski::core::JsonValue::Array geometry;
    geometry.emplace_back(static_cast<std::int64_t>(width));
    geometry.emplace_back(static_cast<std::int64_t>(height));
    settings.setValue(kGeometryKey, nuski::core::JsonValue(std::move(geometry)));
    if (const std::string topic = currentTopicId(); !topic.empty())
        settings.setString(kTopicKey, topic);
    std::string error;
    settings.flush(&error);
}

std::vector<TextSpan> HelpDialog::markdownToTextSpans(std::string_view markdown,
                                                      LinkOpenHandler openHttpsLink)
{
    if (!openHttpsLink) {
        openHttpsLink = [](std::string_view url) { ExternalLinks::open(url, {}); };
    }

    std::vector<TextSpan> output;
    std::string paragraph;
    BlockKind previous = BlockKind::None;
    bool hasOutput = false;
    bool inCode = false;

    for (const std::string_view line : splitLines(markdown)) {
        if (isFence(line)) {
            appendParagraph(output, paragraph, openHttpsLink, previous, hasOutput);
            inCode = !inCode;
            continue;
        }
        if (inCode) {
            appendCodeLine(output, line, previous, hasOutput);
            continue;
        }
        if (handleStructuredLine(line, output, paragraph, openHttpsLink, previous, hasOutput))
            continue;
        const LineShape shape = classifyLine(line);
        if (!shape.blank)
            appendParagraphText(paragraph, shape.content);
        else
            appendParagraph(output, paragraph, openHttpsLink, previous, hasOutput);
    }
    appendParagraph(output, paragraph, openHttpsLink, previous, hasOutput);
    return output;
}

HelpWindow::~HelpWindow()
{
    detachLifetime();
}

bool HelpWindow::openWindow(nuski::EventLoop& loop)
{
    return open(loop, false);
}

bool HelpWindow::openHeadlessWindow(nuski::EventLoop& loop)
{
    return open(loop, true);
}

bool HelpWindow::open(nuski::EventLoop& loop, bool headless)
{
    if (isOpen()) {
        showWindow();
        return true;
    }

    session_.reset();
    dialog_ = nullptr;
    const Geometry geometry = loadGeometry();
    WindowSession::Config config;
    config.title = "Whodis Help";
    config.appId = "net.cyberbrand.whodis";
    config.width = geometry.width;
    config.height = geometry.height;
    config.visible = false;

    try {
        session_ = headless ? WindowSession::createHeadless(loop, config)
                            : WindowSession::createNative(loop, config);
    } catch (const std::exception&) {
        session_.reset();
        return false;
    }

    dialog_ = &session_->root().emplace<HelpDialog>();
    dialog_->semanticId = "helpDialog";
    const nuski::WeakRef weakSelf(*this);
    dialog_->keep(dialog_->closeRequested.connect([weakSelf] {
        weakSelf.invoke([](HelpWindow& host) { host.closeWindow(); });
    }));
    session_->onClose = [weakSelf] {
        weakSelf.invoke([](HelpWindow& host) { host.closeWindow(); });
    };
    showWindow();
    return true;
}

void HelpWindow::showWindow()
{
    if (!isOpen())
        return;
    session_->window().show();
    session_->window().activate();
    session_->requestFrame();
}

void HelpWindow::closeWindow()
{
    if (!session_)
        return;
    persistState();
    if (!session_->window().isClosed())
        session_->window().close();
}

bool HelpWindow::isOpen() const
{
    return session_ && !session_->window().isClosed();
}

void HelpWindow::persistState()
{
    if (!dialog_ || !session_)
        return;
    dialog_->saveState(session_->window().logicalWidth(), session_->window().logicalHeight());
}
