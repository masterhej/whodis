#pragma once

#include "JsonUtil.h"

#include <cstdint>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nuski/core/event_loop.h>
#include <nuski/core/signal.h>

class ChildProcess;

class EngineClient final : public nuski::WeakAnchor {
public:
    explicit EngineClient(nuski::EventLoop& loop);
    ~EngineClient();

    void start();
    bool isReady() const { return protocolVersion_ != 0; }
    int protocolVersion() const { return protocolVersion_; }
    void setHandshakeTimeoutMsForTesting(int ms) { handshakeTimeoutMs_ = ms; }
    void setEnginePathForTesting(const std::filesystem::path& path) { testEnginePath_ = path; }

    std::string request(const std::string& method, const JsonUtil::Object& params = {});
    std::string requestDataStatus();
    std::string requestDataRefresh(const std::vector<std::string>& providers,
                                   const JsonUtil::Object& networkPolicy);
    std::string requestDataImport(const std::string& path, const std::string& provider);
    std::string requestSnapshotList();
    std::string requestSnapshotSave(const std::string& token, const std::string& label);
    std::string requestSnapshotShow(const std::string& reference);
    std::string requestSnapshotRemove(const std::string& reference);
    std::string requestDiff(const JsonUtil::Object& params);
    std::string requestCheck(const JsonUtil::Object& params);
    void cancel(const std::string& requestId);

    nuski::Signal<const std::string&, int, const JsonUtil::Array&> engineReady;
    nuski::Signal<const std::string&> engineUnavailable;
    nuski::Signal<const std::string&, const std::string&, const JsonUtil::Value&> responseReceived;
    nuski::Signal<const std::string&, const std::string&, const std::string&> requestFailed;
    nuski::Signal<const JsonUtil::Object&> progressReceived;
    nuski::Signal<const JsonUtil::Object&> itemReceived;

private:
    void connectChild();
    void cancelHandshake();
    void readOutput(std::string_view chunk);
    void processLine(std::string_view line);
    void processResponse(const JsonUtil::Object& message);
    void processHello(const std::string& id, const JsonUtil::Object& result);
    void processFinished(int exitCode, bool crashed);
    void pruneRestartHistory();
    void stopEngine(std::string message, bool restart = false);

    nuski::EventLoop& loop_;
    std::unique_ptr<ChildProcess> child_;
    std::vector<nuski::ScopedConnection> connections_;
    nuski::EventLoop::TimerId helloTimer_ = 0;
    int handshakeTimeoutMs_ = 15000;
    std::optional<std::filesystem::path> testEnginePath_;
    std::string output_;
    std::map<std::string, std::string> methods_;
    std::deque<nuski::Clock::Time> restarts_;
    std::uint64_t generation_ = 0;
    std::uint64_t nextId_ = 0;
    int protocolVersion_ = 0;
};
