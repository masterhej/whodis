#include "AdvancedDialog.h"

#include "DataGridView.h"
#include "EngineClient.h"
#include "ExternalLinks.h"
#include "SettingsStore.h"
#include "WorkbenchControls.h"

#include <algorithm>
#include <cmath>
#include <limits>

#include <nuski/ui/rich_controls.h>

using namespace JsonUtil;
using namespace nuski::ui;

namespace {
using Strings = std::vector<std::string>;

const Strings protocols{"auto", "rdap", "whois", "rwhois"};
const Strings fallbacks{"unavailable", "none", "any-error"};
const Strings strategies{"first", "all", "fastest", "random", "consensus"};

bool includes(const Strings& choices, std::string_view name)
{
    return std::ranges::find(choices, name) != choices.end();
}

std::string choice(const Object& object, std::string_view key, const Strings& choices)
{
    const auto value = getStringOr(object, key);
    return includes(choices, value) ? value : choices.front();
}

const Object& child(const Object& object, std::string_view key)
{
    static const Object empty;
    const auto* result = getObject(object, key);
    return result ? *result : empty;
}

int integer(const Object& object, std::string_view key, int fallback)
{
    const auto n = getNumberOr(object, key, fallback);
    if (n < std::numeric_limits<int>::min() || n > std::numeric_limits<int>::max() || std::trunc(n) != n)
        return fallback;
    return static_cast<int>(n);
}

Strings normalizedList(const Object& object, std::string_view key)
{
    Strings result;
    for (const auto& value : getStringList(object, key)) {
        auto id = toLowerAscii(trimAscii(value));
        if (!id.empty())
            result.push_back(std::move(id));
    }
    return result;
}

bool validTemplate(const std::string& link)
{
    if (link.empty() || equalsIgnoreCaseAscii(link, "off"))
        return true;
    // Braces are template syntax, not valid characters in a parsed URI.
    auto example = link;
    for (const std::string_view token : {"{type}", "{value}"}) {
        auto at = example.find(token);
        if (at == std::string::npos)
            return false;
        while (at != std::string::npos) {
            example.replace(at, token.size(), "sample");
            at = example.find(token, at + 6);
        }
    }
    return ExternalLinks::canonicalHttpsUrl(example).has_value();
}

bool validEndpoint(const std::string& endpoint)
{
    return endpoint.empty() || (endpoint.find_first_of("?#") == std::string::npos
        && ExternalLinks::canonicalHttpsUrl(endpoint).has_value());
}

std::string summary(const Strings& links, bool disabled)
{
    if (disabled)
        return "Off";
    if (includes(links, "all"))
        return "All services";
    if (includes(links, "off"))
        return "Off";
    if (includes(links, "core"))
        return "Core services";
    if (links.empty())
        return "Custom link only";
    return "Custom (" + std::to_string(links.size()) + ")";
}
} // namespace

void AdvancedDialog::setOptions(const Object& options)
{
    Options next;
    next.protocol = choice(options, "protocol", protocols);
    if (next.protocol != "auto")
        next.server = trimAscii(getStringOr(options, "server"));
    next.fallback = choice(options, "fallback", fallbacks);
    const auto& dns = child(options, "dns");
    const auto resolvers = getStringList(dns, "resolvers");
    next.resolvers = resolvers.empty() ? getStringOr(options, "resolver") : joinStrings(resolvers, ", ");
    next.strategy = choice(dns, "strategy", strategies);
    next.dnssec = getBoolOr(child(dns, "edns"), "dnssec");
    const auto& diagnose = child(options, "diagnose");
    next.globalping = getBoolOr(dns, "globalping") || getBoolOr(diagnose, "remote");
    next.trace = getBoolOr(diagnose, "trace");

    const auto& investigation = child(options, "investigation");
    next.relatedLimit = std::clamp(integer(investigation, "related_limit", 25), 1, 100);
    next.link = trimAscii(getStringOr(investigation, "external_link_template"));
    next.researchLinks = normalizedList(investigation, "link_providers");
    if (next.researchLinks.empty() && next.link.empty())
        next.researchLinks = {"core"};
    next.endpoint = trimAscii(getStringOr(investigation, "otx_endpoint"));
    next.cloudRanges = getBoolOr(investigation, "cloud_ranges");
    const auto enrichments = normalizedList(investigation, "enrichments");
    next.otx = includes(enrichments, "otx");
    next.rpki = includes(enrichments, "rpki");
    next.ct = includes(enrichments, "ct");
    const auto& policy = child(options, "network_policy");
    next.allowPrivate = getBoolOr(policy, "allow_private");
    next.allowInsecureHTTP = getBoolOr(policy, "allow_insecure_http");
    next.timeout = std::clamp(integer(options, "timeout_ms", 15000) / 1000, 1, 600);
    next.refresh = getBoolOr(options, "refresh_bootstrap");
    current_ = std::move(next);
}

Object AdvancedDialog::options() const
{
    const auto& state = current_;
    Object result{{"protocol", state.protocol}, {"fallback", state.fallback}, {"timeout_ms", state.timeout * 1000}};
    if (!state.server.empty())
        result["server"] = state.server;
    Object dns{{"strategy", state.strategy}};
    auto resolvers = splitAscii(state.resolvers, ',', true, true);
    if (!resolvers.empty())
        dns["resolvers"] = makeStringArray(resolvers);
    if (state.dnssec)
        dns["edns"] = Object{{"dnssec", true}};
    if (state.globalping)
        dns["globalping"] = true;
    result["dns"] = std::move(dns);
    if (state.globalping || state.trace)
        result["diagnose"] = Object{{"remote", state.globalping}, {"trace", state.trace}};
    if (state.refresh)
        result["refresh_bootstrap"] = true;

    Object investigation{{"related_limit", state.relatedLimit}};
    if (!state.researchLinks.empty() && !equalsIgnoreCaseAscii(state.link, "off"))
        investigation["link_providers"] = makeStringArray(state.researchLinks);
    if (!state.link.empty())
        investigation["external_link_template"] = state.link;
    if (!state.endpoint.empty())
        investigation["otx_endpoint"] = state.endpoint;
    if (state.cloudRanges)
        investigation["cloud_ranges"] = true;
    Array enrichments;
    if (state.otx)
        enrichments.emplace_back("otx");
    if (state.rpki)
        enrichments.emplace_back("rpki");
    if (state.ct)
        enrichments.emplace_back("ct");
    if (!enrichments.empty())
        investigation["enrichments"] = std::move(enrichments);
    result["investigation"] = std::move(investigation);
    if (hasNonDefaultNetworkPolicy())
        result["network_policy"] = Object{{"allow_private", state.allowPrivate},
                                          {"allow_insecure_http", state.allowInsecureHTTP}};
    return result;
}

Object AdvancedDialog::persistentOptions() const
{
    Value result = options();
    SettingsStore::sanitizeAdvancedOptions(result);
    return std::move(*asObject(result));
}

bool AdvancedDialog::hasNonDefaultNetworkPolicy() const
{
    return current_.allowPrivate || current_.allowInsecureHTTP;
}

namespace {
// Closing the stack itself calls onDismiss, which can emit finished(false).
// Disconnect first so Esc never pops a second layer.
class OptionsModal : public ModalDialog {
public:
    OptionsModal(OverlayStack& stack, UiContext& ctx, std::string id, std::string title, SizeF size)
        : ModalDialog(title), stack_(stack), ctx_(ctx)
        , ok_(buttonBar.emplace<Button>("OK", ButtonVariant::Primary))
    {
        semanticId = id;
        accessibleName = std::move(title);
        preferred = size;
        body.flexGrow = 1;
        ok_.semanticId = id + ".ok";
        auto& cancel = buttonBar.emplace<Button>("Cancel");
        cancel.semanticId = id + ".cancel";
        const auto weak = nuski::WeakRef(*this);
        keep(cancel.clicked.connect(weak, &OptionsModal::reject));
        keep(ok_.clicked.connect(weak, &OptionsModal::submit));
        close_ = finished.connect([this](bool) {
            if (stack_.top() == this)
                stack_.close(ctx_);
        });
    }

    void onDismiss(UiContext& ctx) override
    {
        close_.disconnect();
        ModalDialog::onDismiss(ctx);
    }

    bool onKey(const KeyEvent& event, UiContext& ctx) override
    {
        if (event.pressed && event.key == Key::Return) {
            submit();
            return true;
        }
        return ModalDialog::onKey(event, ctx);
    }

    void connectEdit(LineEdit& edit)
    {
        const auto weak = nuski::WeakRef(*this);
        keep(edit.escapePressed.connect(weak, &OptionsModal::reject));
        keep(edit.enterPressed.connect(weak, &OptionsModal::submit));
    }

protected:
    void paintChildren(Painter& painter, UiContext& ctx) override
    {
        // Keep placeholders and disabled buttons readable against their field background.
        const auto saved = ctx.theme;
        ctx.theme.textMuted = nuski::ensureContrast(saved.textMuted, saved.surfaceSunken);
        ctx.theme.textDisabled = nuski::ensureContrast(saved.textDisabled, saved.surfaceSunken);
        ModalDialog::paintChildren(painter, ctx);
        ctx.theme = saved;
    }

    OverlayStack& stack_;
    UiContext& ctx_;
    Button& ok_;

private:
    void submit()
    {
        if (ok_.states.enabled && stack_.top() == this)
            accept();
    }
    nuski::ScopedConnection close_;
};

using Row = DataGridView::Row;

Row group(std::string title)
{
    Row row{{{std::move(title)}, {""}, {""}}};
    row.isGroup = true;
    row.selectable = false;
    row.cells.front().bold = true;
    return row;
}

bool selectedService(const Strings& selected, const std::string& id, bool core)
{
    if (includes(selected, "all"))
        return true;
    if (includes(selected, "off"))
        return false;
    return includes(selected, "core") ? core : includes(selected, toLowerAscii(id));
}

class ResearchServices final : public OptionsModal {
public:
    ResearchServices(OverlayStack& stack, UiContext& ctx, const Array& providers, const Strings& selected)
        : OptionsModal(stack, ctx, "research", "Research services", {720, 480})
    {
        auto& note = body.emplace<Label>("Whodis creates these links locally. A service receives the domain or IP only when you explicitly open its link.");
        note.wordWrap = true;
        tree_ = &body.emplace<DataGridView>();
        tree_->semanticId = "researchServices";
        tree_->accessibleName = "Research services";
        tree_->flexGrow = 1;
        tree_->setColumns({{"Service", 3, 225}, {"Targets", 2, 150}, {"What it adds", 4, 280}});
        std::vector<Row> groups{group("Core"), group("More")};
        for (const auto& value : providers) {
            if (const auto* provider = asObject(value))
                addProvider(groups, *provider, selected);
        }
        tree_->setTreeRows(std::move(groups));
        auto& presets = body.emplace<FlexBox>(Direction::Row, 8);
        preset(presets, "Core defaults", "core");
        preset(presets, "Select all", "all");
        preset(presets, "Select none", "off");
    }

    Strings selection() const
    {
        Strings chosen, all, core;
        // Children remain available through their root even when collapsed.
        for (std::size_t i = 0; i < tree_->rowCount(); ++i) {
            for (const auto& item : tree_->row(i).children) {
                const auto id = std::string(*asString(item.cells.front().userData));
                all.push_back(id);
                if (i == 0)
                    core.push_back(id);
                if (item.checked)
                    chosen.push_back(id);
            }
        }
        if (chosen.empty())
            return {"off"};
        if (chosen == all)
            return {"all"};
        if (chosen == core)
            return {"core"};
        return chosen;
    }

private:
    static void addProvider(std::vector<Row>& groups, const Object& provider, const Strings& selected)
    {
        const auto id = getStringOr(provider, "id");
        const bool core = getStringOr(provider, "tier") == "core";
        auto targets = getStringList(provider, "targets");
        for (auto& target : targets)
            target = toUpperAscii(target);
        Row row{{{getStringOr(provider, "label")}, {joinStrings(targets, ", ")},
                 {getStringOr(provider, "purpose")}}};
        row.cells.front().userData = id;
        row.checkable = true;
        row.checked = selectedService(selected, id, core);
        groups[core ? 0 : 1].children.push_back(std::move(row));
    }

    void preset(FlexBox& bar, std::string label, std::string mode)
    {
        auto& button = bar.emplace<Button>(std::move(label));
        button.semanticId = "research." + mode;
        keep(button.clicked.connect(nuski::WeakRef(*this), [mode](ResearchServices& self) {
            self.applyPreset(mode);
        }));
    }

    void applyPreset(const std::string& mode)
    {
        std::vector<Row> groups;
        for (std::size_t i = 0; i < tree_->rowCount(); ++i) {
            if (!tree_->row(i).isGroup)
                continue;
            auto& root = groups.emplace_back(tree_->row(i));
            for (auto& item : root.children)
                item.checked = mode == "all" || (i == 0 && mode == "core");
        }
        tree_->setTreeRows(std::move(groups));
    }

    DataGridView* tree_;
};
} // namespace

class AdvancedDialog::Form final : public OptionsModal {
public:
    Form(OverlayStack& stack, UiContext& ctx, AdvancedDialog& controller)
        : OptionsModal(stack, ctx, "advanced", "Advanced Lookup", {800, 760})
        , owner_(controller), links_(controller.current_.researchLinks)
    {
        auto& scroll = body.emplace<ScrollArea>();
        scroll.semanticId = "advancedScroll";
        scroll.accessibleName = "Advanced lookup options";
        scroll.flexGrow = 1;
        auto& form = scroll.emplace<FlexBox>(Direction::Column, 6, 4);
        auto& note = form.emplace<Label>("Normal lookups should use Automatic. Direct servers and RWhois are intended for diagnostics and delegated authorities.");
        note.wordWrap = true;
        const auto& state = controller.current_;
        lookupFields(form, state);
        networkFields(form, state);
        researchFields(form, state);
        timeout_ = &spin(form, "timeout", "Timeout (seconds)", 600, state.timeout);
        refresh_ = &check(form, "refreshBootstrap", "Refresh IANA RDAP service data", state.refresh);
        for (auto& field : form.children())
            field->flexShrink = 0;

        const auto weak = nuski::WeakRef(*this);
        keep(protocol_->changed.connect(weak, [](Form& self, std::size_t) { self.updateState(); }));
        for (auto* input : {server_, link_, endpoint_})
            keep(input->changed.connect(weak, [](Form& self, const std::string&) { self.updateState(); }));
        keep(finished.connect(owner_, [this](AdvancedDialog& owner, bool accepted) {
            owner.form_ = {};
            if (accepted && ok_.states.enabled) {
                owner.current_ = readDraft();
                owner.accepted.emit();
            }
        }));
        updateStatus(controller.status_);
        updateState();
    }

    void updateStatus(const std::string& status)
    {
        status_->accessibleName = status_->tooltip = status;
        if (ctx_.window)
            ctx_.window->requestFrame();
    }

    void updateState()
    {
        server_->states.enabled = protocol_->currentData() != "auto";
        if (!server_->states.enabled && !server_->text().empty())
            server_->setText("");
        const auto link = trimAscii(link_->text());
        const bool disabled = equalsIgnoreCaseAscii(link, "off");
        owner_.invoke([&](AdvancedDialog& owner) {
            choose_->states.enabled = !disabled && !owner.providers_.empty();
        });
        summary_->accessibleName = summary(links_, disabled);
        ok_.tooltip.clear();
        if (protocol_->currentData() == "rwhois" && trimAscii(server_->text()).empty())
            ok_.tooltip = "RWhois requires a direct server.";
        else if (!validTemplate(link))
            ok_.tooltip = "The custom research link must be off or an HTTPS template containing {type} and {value}.";
        else if (!validEndpoint(trimAscii(endpoint_->text())))
            ok_.tooltip = "The OTX endpoint must be an HTTPS URL without credentials, query, or fragment.";
        ok_.states.enabled = ok_.tooltip.empty();
    }

private:
    static FlexBox& field(FlexBox& form, const std::string& label)
    {
        auto& row = form.emplace<FlexBox>(Direction::Row, 8);
        row.align = Align::Center;
        row.emplace<Label>(label + ":").preferred.width = 175;
        return row;
    }

    template<class T, class... Args>
    static T& control(FlexBox& form, std::string id, const std::string& label, Args&&... args)
    {
        auto& widget = field(form, label).emplace<T>(std::forward<Args>(args)...);
        widget.semanticId = std::move(id);
        widget.accessibleName = label;
        widget.flexGrow = 1;
        return widget;
    }

    static CheckBox& check(FlexBox& form, std::string id, std::string label, bool checked)
    {
        auto& widget = form.emplace<CheckBox>(std::move(label), checked);
        widget.semanticId = std::move(id);
        return widget;
    }

    static SpinBox& spin(FlexBox& form, std::string id, const std::string& label, int maximum, int value)
    {
        auto& widget = control<SpinBox>(form, std::move(id), label, 1, maximum, value);
        widget.maxSize.width = 165;
        return widget;
    }

    LineEdit& edit(FlexBox& form, std::string id, const std::string& label,
                   const std::string& value, std::string placeholder)
    {
        auto& widget = control<LineEdit>(form, std::move(id), label, value);
        widget.placeholder = std::move(placeholder);
        connectEdit(widget);
        return widget;
    }

    void lookupFields(FlexBox& form, const Options& state)
    {
        protocol_ = &control<DynamicComboBox>(form, "protocol", "Protocol");
        protocol_->setOptions({"Automatic", "RDAP", "WHOIS", "RWhois"}, protocols);
        protocol_->selectByData(state.protocol);
        server_ = &edit(form, "server", "Direct server", state.server, "Optional host or RDAP URL");
        fallback_ = &control<DynamicComboBox>(form, "fallback", "Fallback");
        fallback_->setOptions({"Only when unavailable", "Strict — no fallback", "Try both after any error"}, fallbacks);
        fallback_->selectByData(state.fallback);
        resolvers_ = &edit(form, "resolvers", "DNS resolvers", state.resolvers, "system, tls://dns.example, https://…");
        resolvers_->tooltip = "Comma-separated resolver URIs. Leave empty to use the system resolver.";
        strategy_ = &control<DynamicComboBox>(form, "strategy", "Resolver strategy");
        strategy_->setOptions({"First successful", "Query all", "Fastest", "Random", "Consensus"}, strategies);
        strategy_->selectByData(state.strategy);
        dnssec_ = &check(form, "dnssec", "Request DNSSEC records", state.dnssec);
        globalping_ = &check(form, "globalping", "Remote DNS probes via Globalping (shares the target)", state.globalping);
        trace_ = &check(form, "trace", "Include a local network path trace in Diagnose", state.trace);
    }

    void networkFields(FlexBox& form, const Options& state)
    {
        otx_ = &check(form, "otxEnrichmentCheck", "Use AlienVault OTX passive DNS in Investigate (shares discovered IPs)", state.otx);
        rpki_ = &check(form, "rpkiEnrichmentCheck", "BGP / RPKI origin & ROA validation (shares discovered IPs)", state.rpki);
        ct_ = &check(form, "ctEnrichmentCheck", "Certificate Transparency history via crt.sh (shares domain)", state.ct);
        cloud_ = &check(form, "cloudRangesCheck", "Use official cloud/CDN IP range datasets in Investigate", state.cloudRanges);
        cloud_->tooltip = "Uses only locally cached official provider datasets unless you refresh or import them manually.";
        auto& actions = field(form, "Cloud/CDN ranges");
        auto& refresh = actions.emplace<Button>("Refresh Datasets Now");
        refresh.semanticId = "refreshCloudRangesButton";
        refresh.tooltip = "Download the current official cloud/CDN IP range datasets now.";
        keep(refresh.clicked.connect(owner_, &AdvancedDialog::refreshCloudRanges));
        auto& import = actions.emplace<Button>("Import File…");
        import.semanticId = "importCloudRangesButton";
        import.tooltip = "Import a provider dataset from a local file.";
        keep(import.clicked.connect(nuski::WeakRef(*this), &Form::chooseImport));
        status_ = &form.emplace<Label>();
        status_->semanticId = "cloudRangeStatusLabel";
        status_->wordWrap = true;
        private_ = &check(form, "allowPrivateNetworkCheck", "Allow private/internal destinations — per-run only", state.allowPrivate);
        private_->tooltip = "Permits this run to contact private or internal network destinations. This choice is never saved.";
        insecure_ = &check(form, "allowInsecureHTTPCheck", "Allow insecure HTTP RDAP — per-run only", state.allowInsecureHTTP);
        insecure_->tooltip = "Permits insecure HTTP RDAP endpoints for this run. This choice is never saved.";
    }

    void researchFields(FlexBox& form, const Options& state)
    {
        related_ = &spin(form, "relatedLimit", "Related results", 100, state.relatedLimit);
        auto& services = field(form, "Research services");
        summary_ = &services.emplace<Label>();
        summary_->semanticId = "researchLinksSummary";
        summary_->flexGrow = 1;
        choose_ = &services.emplace<Button>("Choose…");
        choose_->semanticId = "chooseResearchLinks";
        keep(choose_->clicked.connect(nuski::WeakRef(*this), &Form::chooseResearch));
        link_ = &edit(form, "investigationLink", "Custom research link", state.link, "Optional HTTPS template or off");
        link_->tooltip = "Custom links must contain {type} and {value}. They are shown but never opened automatically.";
        endpoint_ = &edit(form, "otxEndpoint", "OTX endpoint", state.endpoint, "https://otx.alienvault.com/api/v1");
        endpoint_->tooltip = "Optional OTX-compatible API base URL. API keys are read only from WHODIS_OTX_API_KEY.";
    }

    Options readDraft() const
    {
        Options result;
        result.protocol = protocol_->currentData();
        if (result.protocol != "auto")
            result.server = trimAscii(server_->text());
        result.fallback = fallback_->currentData();
        result.resolvers = resolvers_->text();
        result.strategy = strategy_->currentData();
        result.dnssec = dnssec_->states.checked;
        result.globalping = globalping_->states.checked;
        result.trace = trace_->states.checked;
        result.otx = otx_->states.checked;
        result.rpki = rpki_->states.checked;
        result.ct = ct_->states.checked;
        result.cloudRanges = cloud_->states.checked;
        result.allowPrivate = private_->states.checked;
        result.allowInsecureHTTP = insecure_->states.checked;
        result.relatedLimit = static_cast<int>(related_->value());
        result.researchLinks = links_;
        result.link = trimAscii(link_->text());
        result.endpoint = trimAscii(endpoint_->text());
        result.timeout = static_cast<int>(timeout_->value());
        result.refresh = refresh_->states.checked;
        return result;
    }

    void chooseResearch()
    {
        if (!choose_->states.enabled || stack_.top() != this)
            return;
        owner_.invoke([this](AdvancedDialog& owner) {
            auto dialog = std::make_unique<ResearchServices>(stack_, ctx_, owner.providers_, links_);
            dialog->keep(dialog->finished.connect(nuski::WeakRef(*this),
                [picker = dialog.get()](Form& self, bool accepted) {
                    if (accepted) {
                        self.links_ = picker->selection();
                        self.updateState();
                    }
                }));
            stack_.push(std::move(dialog), ctx_);
        });
    }

    void chooseImport()
    {
        if (stack_.top() != this)
            return;
        const nuski::WeakRef guard(*this);
        std::function<std::string()> picker;
        owner_.invoke([&](AdvancedDialog& owner) { picker = owner.picker_; });
        std::string path;
        if (picker) {
            path = picker();
        } else {
            nuski::window::FileDialogOptions options;
            options.title = "Import cloud/CDN ranges";
            const auto paths = nuski::window::openFileDialog(ctx_.window, options);
            if (!paths.empty())
                path = paths.front();
        }
        if (guard.alive() && !path.empty() && stack_.top() == this)
            promptProvider(path);
    }

    void promptProvider(const std::string& path)
    {
        auto prompt = std::make_unique<OptionsModal>(stack_, ctx_, "provider", "Cloud/CDN provider", SizeF{420, 0});
        auto& provider = control<LineEdit>(prompt->body, "providerName", "Provider name", "aws");
        provider.select(0, provider.text().size());
        prompt->connectEdit(provider);
        prompt->keep(prompt->finished.connect(owner_, [path, &provider](AdvancedDialog& owner, bool accepted) {
            const auto name = trimAscii(provider.text());
            if (accepted && !name.empty())
                owner.importCloudRanges(path, name);
        }));
        stack_.push(std::move(prompt), ctx_);
        ctx_.focus(&provider);
    }

    nuski::WeakRef<AdvancedDialog> owner_;
    Strings links_;
    DynamicComboBox *protocol_, *fallback_, *strategy_;
    LineEdit *server_, *resolvers_, *link_, *endpoint_;
    CheckBox *dnssec_, *globalping_, *trace_, *otx_, *rpki_, *ct_, *cloud_, *private_, *insecure_, *refresh_;
    SpinBox *related_, *timeout_;
    Label *status_, *summary_;
    Button* choose_;
};

ModalDialog& AdvancedDialog::open(OverlayStack& stack, UiContext& ctx)
{
    auto form = std::make_unique<Form>(stack, ctx, *this);
    auto& dialog = *form;
    form_ = nuski::WeakRef(dialog);
    stack.push(std::move(form), ctx);
    return dialog;
}

void AdvancedDialog::setInvestigationLinkProviders(Array providers)
{
    providers_ = std::move(providers);
    form_.invoke(&Form::updateState);
}

void AdvancedDialog::setEngineClient(EngineClient* engine)
{
    connections_.clear();
    engine_ = {};
    if (!engine)
        return;
    engine_ = nuski::WeakRef(*engine);
    const auto weak = nuski::WeakRef(*this);
    connections_.push_back(engine->engineReady.connect(engine_,
        [](EngineClient& client, const std::string&, int, const Array&) { client.requestDataStatus(); }));
    connections_.push_back(engine->responseReceived.connect(weak,
        [](AdvancedDialog& self, const std::string&, const std::string& method, const Value& result) {
            const auto* payload = asObject(result);
            if (!method.starts_with("data.") || !payload)
                return;
            const auto* providers = getArray(*payload, "providers");
            const auto warnings = joinStrings(getStringList(*payload, "warnings"), "; ");
            self.setCloudRangeStatus(providers ? *providers : Array{}, warnings);
        }));
    connections_.push_back(engine->requestFailed.connect(weak,
        [](AdvancedDialog& self, const std::string&, const std::string& method, const std::string& message) {
            if (method.starts_with("data."))
                self.updateStatus(message);
        }));
    if (engine->isReady())
        engine->requestDataStatus();
}

void AdvancedDialog::setCloudRangeStatus(const Array& providers, const std::string& message)
{
    Strings entries;
    for (const auto& value : providers) {
        const auto* provider = asObject(value);
        if (!provider)
            continue;
        const auto name = getStringOr(*provider, "provider");
        if (!name.empty())
            entries.push_back(name + " (" + std::to_string(integer(*provider, "count", 0)) + " ranges)");
    }
    datasets_ = entries.empty() ? "" : "Datasets: " + joinStrings(entries, ", ");
    updateStatus(message);
}

void AdvancedDialog::updateStatus(const std::string& message)
{
    status_ = message;
    if (!datasets_.empty()) {
        if (!status_.empty())
            status_ += " — ";
        status_ += datasets_;
    }
    if (status_.empty())
        status_ = "No cloud/CDN datasets loaded.";
    form_.invoke([&](Form& form) { form.updateStatus(status_); });
}

void AdvancedDialog::refreshCloudRanges()
{
    const nuski::WeakRef guard(*this);
    refreshCloudRangesRequested.emit();
    if (!guard.alive())
        return;
    engine_.invoke([this](EngineClient& client) {
        if (client.isReady()) {
            updateStatus("Refreshing cloud/CDN datasets…");
            client.requestDataRefresh({}, {});
        }
    });
}

void AdvancedDialog::importCloudRanges(std::string path, std::string provider)
{
    const nuski::WeakRef guard(*this);
    importCloudRangesRequested.emit(path, provider);
    if (!guard.alive())
        return;
    engine_.invoke([&](EngineClient& client) {
        if (client.isReady()) {
            updateStatus("Importing cloud/CDN dataset…");
            client.requestDataImport(path, provider);
        }
    });
}
