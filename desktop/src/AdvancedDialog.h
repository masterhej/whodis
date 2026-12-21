#pragma once

#include "JsonUtil.h"

#include <nuski/ui/overlays.h>

class EngineClient;

// Owns the accepted session settings. Each overlay edits a private draft.
class AdvancedDialog final : public nuski::WeakAnchor {
public:
    nuski::ui::ModalDialog& open(nuski::ui::OverlayStack&, nuski::ui::UiContext&);
    JsonUtil::Object options() const;
    JsonUtil::Object persistentOptions() const;
    void setOptions(const JsonUtil::Object&);
    bool hasNonDefaultNetworkPolicy() const;
    void setInvestigationLinkProviders(JsonUtil::Array);
    void setEngineClient(EngineClient*);
    void setCloudRangeStatus(const JsonUtil::Array& providers, const std::string& message = {});
    const std::string& cloudRangeStatus() const { return status_; }
    void setFilePickerForTesting(std::function<std::string()> picker) { picker_ = std::move(picker); }

    nuski::Signal<> accepted, refreshCloudRangesRequested;
    nuski::Signal<const std::string&, const std::string&> importCloudRangesRequested;

private:
    struct Options {
        std::string protocol = "auto", server, fallback = "unavailable";
        std::string resolvers, strategy = "first";
        bool dnssec = false, globalping = false, trace = false;
        bool otx = false, rpki = false, ct = false, cloudRanges = false;
        bool allowPrivate = false, allowInsecureHTTP = false;
        int relatedLimit = 25;
        std::vector<std::string> researchLinks{"core"};
        std::string link, endpoint;
        int timeout = 15;
        bool refresh = false;
    };
    class Form;
    void refreshCloudRanges();
    void importCloudRanges(std::string path, std::string provider);
    void updateStatus(const std::string& message);

    Options current_;
    JsonUtil::Array providers_;
    std::string datasets_, status_ = "No cloud/CDN datasets loaded.";
    std::function<std::string()> picker_;
    nuski::WeakRef<Form> form_;
    nuski::WeakRef<EngineClient> engine_;
    std::vector<nuski::ScopedConnection> connections_;
};
