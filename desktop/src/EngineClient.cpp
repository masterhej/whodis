#include "EngineClient.h"

#include "ChildProcess.h"

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <sstream>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

namespace {
namespace fs = std::filesystem;
using JsonUtil::Object;
using JsonUtil::Value;
constexpr int minimumProtocolVersion = 5;
constexpr int preferredProtocolVersion = 6;
constexpr std::size_t maximumFrameBytes = 64 * 1024 * 1024;
constexpr std::size_t maximumAutomaticRestarts = 3;
constexpr auto restartWindow = std::chrono::seconds(60);
constexpr auto invalidData = "The Whodis engine returned invalid data.";

fs::path executablePath(const fs::path& candidate)
{
    std::error_code error;
    if (candidate.empty() || !fs::is_regular_file(candidate, error))
        return {};
#ifndef _WIN32
    if (access(candidate.c_str(), X_OK) != 0)
        return {};
#endif
    return fs::canonical(candidate, error);
}

fs::path applicationDirectory()
{
#ifdef _WIN32
    std::wstring buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!length || length >= buffer.size())
        return {};
    buffer.resize(length);
    return fs::path(buffer).parent_path();
#elif defined(__APPLE__)
    std::error_code error;
    std::uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0)
        return {};
    return fs::canonical(buffer.c_str(), error).parent_path();
#else
    std::error_code error;
    return fs::read_symlink("/proc/self/exe", error).parent_path();
#endif
}

#ifdef _WIN32
std::wstring environmentVariable(const wchar_t* key)
{
    const DWORD size = GetEnvironmentVariableW(key, nullptr, 0);
    if (!size)
        return {};
    std::wstring value(size, L'\0');
    const DWORD length = GetEnvironmentVariableW(key, value.data(), size);
    if (length >= size)
        return {};
    value.resize(length);
    return value;
}
#endif

fs::path locateEngine()
{
#ifdef _WIN32
    const auto configured = environmentVariable(L"WHODIS_GUI_ENGINE");
    const auto searchPath = environmentVariable(L"PATH");
    constexpr auto separator = L';';
    constexpr auto name = L"whodis-gui-engine.exe";
#else
    const auto* overridePath = std::getenv("WHODIS_GUI_ENGINE");
    const auto* pathList = std::getenv("PATH");
    const std::string configured = overridePath ? overridePath : "";
    const std::string searchPath = pathList ? pathList : "";
    constexpr auto separator = ':';
    constexpr auto name = "whodis-gui-engine";
#endif
    if (auto path = executablePath(configured); !path.empty())
        return path;

    const auto app = applicationDirectory();
    if (!app.empty()) {
        for (const auto* dir : {".", "../Helpers", "../lib/whodis", "../libexec/whodis"}) {
            if (auto path = executablePath(app / dir / name); !path.empty())
                return path;
        }
    }
    for (const auto* dir : {
#if defined(__linux__) && defined(WHODIS_ENGINE_LIBEXEC_DIR)
             WHODIS_ENGINE_LIBEXEC_DIR,
#endif
             "/usr/lib/whodis", "/usr/libexec/whodis"}) {
        if (auto path = executablePath(fs::path(dir) / name); !path.empty())
            return path;
    }
    if (!searchPath.empty()) {
        std::basic_istringstream<fs::path::value_type> paths(searchPath);
        fs::path::string_type dir;
        while (std::getline(paths, dir, separator)) {
            if (dir.empty())
                continue;
            if (auto path = executablePath(fs::path(dir) / name); !path.empty())
                return path;
        }
    }
    return {};
}

int helloProtocol(const Object& result)
{
    const double number = JsonUtil::getNumberOr(result, "protocol_version");
    if (number < std::numeric_limits<int>::min() || number > std::numeric_limits<int>::max()
        || std::trunc(number) != number)
        return 0;
    return static_cast<int>(number);
}
} // namespace

EngineClient::EngineClient(nuski::EventLoop& loop) : loop_(loop) {}

EngineClient::~EngineClient()
{
    detachLifetime();
    cancelHandshake();
    connections_.clear();
    child_.reset();
}

void EngineClient::start()
{
    if (child_)
        return;
    ++generation_;
    const auto path = testEnginePath_ ? executablePath(*testEnginePath_) : locateEngine();
    if (path.empty()) {
        stopEngine("The private whodis-gui-engine executable could not be found.");
        return;
    }
    child_ = std::make_unique<ChildProcess>(loop_);
    connectChild();
    std::string error;
    if (!child_->start(path, error)) {
        stopEngine("Could not start the Whodis engine: " + error);
        return;
    }
    helloTimer_ = loop_.addTimer(handshakeTimeoutMs_, false,
        [weak = nuski::WeakRef(*this), generation = generation_] {
            weak.invoke([generation](EngineClient& self) {
                if (self.generation_ == generation && !self.isReady())
                    self.stopEngine("The Whodis engine did not complete its handshake.");
            });
        });
    request("hello", {{"protocol_version", preferredProtocolVersion}});
}

void EngineClient::connectChild()
{
    auto connect = [this, generation = generation_](auto& signal, auto callback) {
        connections_.push_back(signal.connect(nuski::WeakRef(*this),
            [generation, callback](EngineClient& self, const auto&... args) {
                if (self.generation_ == generation)
                    std::invoke(callback, self, args...);
            }));
    };
    connect(child_->standardOutput, &EngineClient::readOutput);
    connect(child_->standardError, [](EngineClient&, std::string_view chunk) {
        const auto diagnostics = JsonUtil::trimAscii(chunk);
        if (!diagnostics.empty())
            std::cerr << "whodis-gui-engine: " << diagnostics << '\n';
    });
    connect(child_->communicationError, [](EngineClient& self, const std::string& error) {
        self.stopEngine("Could not communicate with the Whodis engine: " + error);
    });
    connect(child_->finished, &EngineClient::processFinished);
}

void EngineClient::cancelHandshake()
{
    if (helloTimer_)
        loop_.cancelTimer(std::exchange(helloTimer_, 0));
}

std::string EngineClient::requestDataStatus()
{
    return request("data.status");
}

std::string EngineClient::requestDataRefresh(const std::vector<std::string>& providers,
                                             const Object& networkPolicy)
{
    Object params;
    if (!providers.empty())
        params.emplace("providers", JsonUtil::makeStringArray(providers));
    if (!networkPolicy.empty())
        params.emplace("network_policy", networkPolicy);
    return request("data.refresh", params);
}

std::string EngineClient::requestDataImport(const std::string& path, const std::string& provider)
{
    return request("data.import", {{"path", path}, {"provider", provider}});
}

std::string EngineClient::requestSnapshotList()
{
    return request("snapshot.list");
}

std::string EngineClient::requestSnapshotSave(const std::string& token, const std::string& label)
{
    return request("snapshot.save", {{"token", token}, {"label", label}});
}

std::string EngineClient::requestSnapshotShow(const std::string& reference)
{
    return request("snapshot.show", {{"reference", reference}});
}

std::string EngineClient::requestSnapshotRemove(const std::string& reference)
{
    return request("snapshot.remove", {{"reference", reference}});
}

std::string EngineClient::requestDiff(const Object& params)
{
    return request("diff.run", params);
}

std::string EngineClient::requestCheck(const Object& params)
{
    return request("check.run", params);
}

void EngineClient::cancel(const std::string& requestId)
{
    request("cancel", {{"request_id", requestId}});
}

std::string EngineClient::request(const std::string& method, const Object& params)
{
    const auto id = std::to_string(++nextId_);
    Object message{{"jsonrpc", "2.0"}, {"id", id}, {"method", method}};
    if (!params.empty())
        message.emplace("params", params);
    auto frame = Value(std::move(message)).serialize();
    frame += '\n';
    methods_.emplace(id, method);
    loop_.post(nuski::WeakRef(*this),
        [generation = generation_, id, frame = std::move(frame)](EngineClient& self) mutable {
            if (!self.methods_.contains(id))
                return;
            if (self.generation_ != generation || !self.child_) {
                const auto pending = self.methods_.extract(id);
                self.requestFailed.emit(id, pending.mapped(), "The Whodis engine is not running.");
                return;
            }
            // A closed pipe has a pending exit or communication error. Let
            // that event resolve the requests after the final output drains.
            if (!self.child_->write(std::move(frame)) && !self.child_->inputClosed())
                self.stopEngine("Could not write to the Whodis engine.");
        });
    return id;
}

void EngineClient::readOutput(std::string_view chunk)
{
    const nuski::WeakRef guard(*this);
    const auto generation = generation_;
    while (!chunk.empty()) {
        const auto newline = chunk.find('\n');
        const auto part = chunk.substr(0, newline);
        if (part.size() > maximumFrameBytes - output_.size()) {
            stopEngine("The Whodis engine returned a response that was too large.");
            return;
        }
        output_.append(part);
        if (newline == std::string_view::npos)
            return;
        chunk.remove_prefix(newline + 1);
        const auto line = JsonUtil::trimAscii(std::exchange(output_, {}));
        if (!line.empty())
            processLine(line);
        if (!guard.alive() || generation != generation_)
            return;
    }
}

void EngineClient::processLine(std::string_view line)
{
    const auto message = JsonUtil::parseObject(line);
    if (!message || JsonUtil::getString(*message, "jsonrpc") != "2.0") {
        stopEngine(invalidData);
        return;
    }
    if (!message->contains("method")) {
        processResponse(*message);
        return;
    }
    const auto method = JsonUtil::getString(*message, "method");
    const auto* params = JsonUtil::getObject(*message, "params");
    if (!params || message->contains("id") || message->contains("result") || message->contains("error")) {
        stopEngine(invalidData);
        return;
    }
    if (method == "progress")
        progressReceived.emit(*params);
    else if (method == "item")
        itemReceived.emit(*params);
    else
        stopEngine(invalidData);
}

void EngineClient::processResponse(const Object& message)
{
    const auto id = JsonUtil::getStringOr(message, "id");
    const auto* result = JsonUtil::find(message, "result");
    const auto* error = JsonUtil::getObject(message, "error");
    const auto reason = error ? JsonUtil::getString(*error, "message") : std::nullopt;
    if (!methods_.contains(id) || message.contains("params")
        || (message.contains("error") ? result || !reason : !result || !JsonUtil::isObject(*result))) {
        stopEngine(invalidData);
        return;
    }

    const auto method = methods_.at(id);
    if (method == "hello") {
        if (reason) {
            stopEngine(*reason);
            return;
        }
        const nuski::WeakRef guard(*this);
        const auto generation = generation_;
        processHello(id, *JsonUtil::asObject(*result));
        if (!guard.alive() || generation != generation_)
            return;
    } else {
        methods_.erase(id);
    }
    if (reason)
        requestFailed.emit(id, method, *reason);
    else
        responseReceived.emit(id, method, *result);
}

void EngineClient::processHello(const std::string& id, const Object& result)
{
    const int version = helloProtocol(result);
    if (version < minimumProtocolVersion || version > preferredProtocolVersion) {
        stopEngine("GUI protocols 5\xE2\x80\x93" "6 are incompatible with engine protocol "
                   + std::to_string(version) + ".");
        return;
    }
    protocolVersion_ = version;
    cancelHandshake();
    pruneRestartHistory();
    methods_.erase(id);
    const auto* providers = JsonUtil::getArray(result, "investigation_link_providers");
    const JsonUtil::Array empty;
    engineReady.emit(JsonUtil::getStringOr(result, "engine_version"), version, providers ? *providers : empty);
}

void EngineClient::pruneRestartHistory()
{
    const auto now = loop_.now();
    while (!restarts_.empty() && now - restarts_.front() >= restartWindow)
        restarts_.pop_front();
}

void EngineClient::processFinished(int exitCode, bool crashed)
{
    pruneRestartHistory();
    const bool restart = restarts_.size() < maximumAutomaticRestarts;
    if (restart)
        restarts_.push_back(loop_.now());
    stopEngine(crashed ? "The Whodis engine crashed."
                       : "The Whodis engine exited with code " + std::to_string(exitCode) + ".",
               restart);
}

void EngineClient::stopEngine(std::string message, bool restart)
{
    const auto generation = ++generation_;
    protocolVersion_ = 0;
    cancelHandshake();
    connections_.clear();
    if (child_)
        child_->kill();
    child_.reset();
    const auto pending = std::exchange(methods_, {});
    output_ = {};
    const nuski::WeakRef guard(*this);
    for (const auto& [id, method] : pending) {
        requestFailed.emit(id, method, message);
        if (!guard.alive())
            return;
    }
    if (generation != generation_)
        return;
    engineUnavailable.emit(message);
    if (guard.alive() && generation == generation_ && restart)
        start();
}
