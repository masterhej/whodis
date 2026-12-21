#include "ChildProcess.h"
#include "EngineClient.h"
#include "TestSupport.h"

#include <cstdio>
#include <cstdlib>
#include <set>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <signal.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

namespace {
using namespace std::chrono_literals;
using JsonUtil::Array;
using JsonUtil::Object;
using JsonUtil::Value;
using WhodisTest::waitUntil;

std::filesystem::path selfPath;

// The test binary owns its environment. Child launches inherit the current
// mode, including launches made automatically after a crash.
void selectEngine(const std::string& mode = "echo")
{
#ifdef _WIN32
    REQUIRE(SetEnvironmentVariableW(L"WHODIS_GUI_ENGINE", selfPath.c_str()));
    const std::wstring wideMode(mode.begin(), mode.end());
    REQUIRE(SetEnvironmentVariableW(L"WHODIS_TEST_ENGINE_MODE", wideMode.c_str()));
#else
    REQUIRE(setenv("WHODIS_GUI_ENGINE", selfPath.c_str(), 1) == 0);
    REQUIRE(setenv("WHODIS_TEST_ENGINE_MODE", mode.c_str(), 1) == 0);
#endif
}

void sendFrame(Object frame)
{
    frame.emplace("jsonrpc", "2.0");
    std::cout << Value(std::move(frame)).serialize() << '\n' << std::flush;
}

void sendHello(std::string_view mode, const Object& request)
{
    if (mode == "silent")
        return;
    const auto* params = JsonUtil::getObject(request, "params");
    if (!params || JsonUtil::getInt64(*params, "protocol_version") != 6)
        return;
    const auto id = request.at("id");
    if (mode == "denied") {
        sendFrame({{"id", id}, {"error", Object{{"message", "Access denied."}}}});
        return;
    }
    if (mode == "crlf") {
        const Object frame{{"jsonrpc", "2.0"}, {"id", id}, {"result", Object{{"protocol_version", 6}}}};
        std::cout << " \t\r\n\v " << Value(frame).serialize() << " \t\r\n" << std::flush;
        return;
    }
    const int version = mode == "v5" ? 5 : mode == "old" ? 4 : 6;
    sendFrame({{"id", id}, {"result", Object{
        {"protocol_version", version}, {"engine_version", "test"},
        {"investigation_link_providers", Array{Object{{"id", "example"}}}}}}});
}

void sendInvalid(std::string_view mode, const Value& id)
{
    if (mode == "oversized") {
        const std::string chunk(64 * 1024, 'x');
        for (int i = 0; i <= 1024 && std::cout; ++i)
            std::cout << chunk;
        std::cout.flush();
    } else if (mode == "wrong-version") {
        sendFrame({{"jsonrpc", "1.0"}, {"id", id}, {"result", Object{}}});
    } else if (mode == "unknown-id") {
        sendFrame({{"id", "unknown"}, {"result", Object{}}});
    } else if (mode == "both") {
        sendFrame({{"id", id}, {"result", Object{}}, {"error", Object{{"message", "error"}}}});
    } else if (mode == "bad-result") {
        sendFrame({{"id", id}, {"result", Array{}}});
    } else if (mode == "bad-error") {
        sendFrame({{"id", id}, {"error", Object{{"message", 42}}}});
    } else if (mode == "bad-notification") {
        sendFrame({{"method", "item"}, {"params", Array{}}});
    } else {
        std::cout << "{invalid json}\n" << std::flush;
    }
}

void stream(const Object& request)
{
    const auto& id = request.at("id");
    const auto& params = *JsonUtil::getObject(request, "params");
    auto targets = JsonUtil::getStringList(params, "targets");
    Array items;
    int index = 0;
    for (const auto& target : targets) {
        items.emplace_back(Object{{"input", target}});
        sendFrame({{"method", "item"}, {"params", Object{
            {"request_id", id}, {"index", index++}, {"item", items.back()}}}});
    }
    sendFrame({{"id", id}, {"result", Object{{"token", "stream-token"}, {"items", items}}}});
}

int runTestEngine(std::string_view mode)
{
    if (mode == "startup-crash")
        return 23;
    if (mode == "closed-input") {
        std::fclose(stdin);
        std::cout << "ready" << std::flush;
        std::this_thread::sleep_for(10s);
        return 0;
    }
#ifndef _WIN32
    if (mode == "log-on-eof") {
        std::signal(SIGPIPE, SIG_DFL);
        if (std::cin.get() != std::char_traits<char>::eof())
            return 1;
        std::cout << std::string(256 * 1024, 'o') << std::flush;
        std::cerr << "shutdown complete\n" << std::flush;
        return std::cout && std::cerr ? 0 : 2;
    }
#endif
    if (mode == "drain") {
        std::cout << std::string(256 * 1024, 'o') << std::flush;
        std::cerr << std::string(192 * 1024, 'e') << std::flush;
        std::fclose(stdout);
        std::fclose(stderr);
        std::this_thread::sleep_for(100ms);
        return 17;
    }
    if (mode == "stubborn") {
#ifndef _WIN32
        std::signal(SIGTERM, SIG_IGN);
#endif
        std::cout << "ready" << std::flush;
        std::this_thread::sleep_for(10s);
        return 0;
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        const auto request = JsonUtil::parseObject(line);
        if (!request)
            return 2;
        const auto method = JsonUtil::getStringOr(*request, "method");
        const auto& id = request->at("id");
        if (method == "hello") {
            sendHello(mode, *request);
        } else if (method == "signal-crash") {
            sendFrame({{"method", "progress"}, {"params", *request}});
#ifdef _WIN32
            ExitProcess(0xC0000005UL);
#else
            std::raise(SIGKILL);
#endif
        } else if (method == "crash") {
            return 1;
        } else if (method == "invalid") {
            sendInvalid(mode, id);
        } else if (method == "stale") {
            std::cout << "broken\n"
                         "{\"jsonrpc\":\"2.0\",\"method\":\"item\",\"params\":{}}\n"
                         "broken again\n" << std::flush;
        } else if (method == "fail") {
            sendFrame({{"id", id}, {"error", Object{{"code", -32000}, {"message", "failed"}}}});
        } else {
            sendFrame({{"method", "progress"}, {"params", *request}});
            if (method == "run")
                stream(*request);
        }
    }
    return 0;
}

void startReady(nuski::EventLoop& loop, EngineClient& engine)
{
    engine.start();
    REQUIRE(waitUntil(loop, [&] { return engine.isReady(); }, 3000));
}

TEST_CASE("hello negotiates v6 and streams progress, items and response in order")
{
    selectEngine("stream");
    nuski::EventLoop loop;
    EngineClient engine(loop);
    std::vector<std::string> events;
    std::string id;
    auto ready = engine.engineReady.connect([&](const std::string& version, int protocol, const Array& providers) {
        CHECK(version == "test");
        CHECK(protocol == 6);
        CHECK(engine.isReady());
        CHECK(providers == (Array{Object{{"id", "example"}}}));
        events.push_back("ready");
    });
    auto progress = engine.progressReceived.connect([&](const Object& request) {
        CHECK(JsonUtil::getString(request, "id") == id);
        events.push_back("progress");
    });
    auto item = engine.itemReceived.connect([&](const Object& notification) {
        CHECK(JsonUtil::getString(notification, "request_id") == id);
        const auto index = JsonUtil::getInt64Or(notification, "index", -1);
        CHECK(index == static_cast<int>(events.size()) - 3);
        const auto* value = JsonUtil::getObject(notification, "item");
        REQUIRE(value);
        CHECK(JsonUtil::getString(*value, "input") == (index == 0 ? "one.example" : "two.example"));
        events.push_back("item");
    });
    auto response = engine.responseReceived.connect(
        [&](const std::string& key, const std::string& method, const Value& result) {
            events.push_back(method);
            CHECK(key == (method == "hello" ? "1" : id));
            if (method == "run") {
                REQUIRE(JsonUtil::isObject(result));
                CHECK(JsonUtil::getString(*JsonUtil::asObject(result), "token") == "stream-token");
            }
        });
    startReady(loop, engine);
    CHECK(engine.protocolVersion() == 6);
    id = engine.request("run", {{"targets", Array{"one.example", "two.example"}}});
    CHECK(id == "2");
    REQUIRE(waitUntil(loop, [&] { return events.size() >= 6; }, 3000));
    CHECK(events == (std::vector<std::string>{"ready", "hello", "progress", "item", "item", "run"}));
}

TEST_CASE("hello accepts CRLF frames with surrounding ASCII whitespace and blank lines")
{
    selectEngine("crlf");
    nuski::EventLoop loop;
    EngineClient engine(loop);
    startReady(loop, engine);
    CHECK(engine.protocolVersion() == 6);
}

TEST_CASE("v5 fallback and exact convenience request encodings")
{
    selectEngine("v5");
    nuski::EventLoop loop;
    EngineClient engine(loop);
    startReady(loop, engine);
    CHECK(engine.protocolVersion() == 5);
    std::vector<Object> requests;
    auto progress = engine.progressReceived.connect([&](const Object& obj) { requests.push_back(obj); });
    const Object policy{{"allow_private", true}};
    const Object diff{{"before", "a"}, {"after", "b"}};
    const Object check{{"token", "token-1"}};
    const auto first = engine.requestDataStatus();
    engine.requestDataRefresh({"aws", "gcp"}, policy);
    engine.requestDataImport("ranges.json", "aws");
    engine.requestSnapshotList();
    engine.requestSnapshotSave("token-1", "baseline");
    engine.requestSnapshotShow("snapshot-1");
    engine.requestSnapshotRemove("snapshot-1");
    engine.requestDiff(diff);
    engine.requestCheck(check);
    engine.cancel(first);
    engine.requestDataRefresh({}, {});

    const std::vector<std::pair<std::string, Object>> expected{
        {"data.status", {}},
        {"data.refresh", {{"providers", Array{"aws", "gcp"}}, {"network_policy", policy}}},
        {"data.import", {{"path", "ranges.json"}, {"provider", "aws"}}},
        {"snapshot.list", {}},
        {"snapshot.save", {{"token", "token-1"}, {"label", "baseline"}}},
        {"snapshot.show", {{"reference", "snapshot-1"}}},
        {"snapshot.remove", {{"reference", "snapshot-1"}}},
        {"diff.run", diff}, {"check.run", check}, {"cancel", {{"request_id", "2"}}},
        {"data.refresh", {}},
    };
    REQUIRE(waitUntil(loop, [&] { return requests.size() == expected.size(); }, 3000));
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto& [method, params] = expected[i];
        Object frame{{"jsonrpc", "2.0"}, {"id", std::to_string(i + 2)}, {"method", method}};
        if (!params.empty())
            frame.emplace("params", params);
        CHECK(requests[i] == frame);
    }
}

TEST_CASE("invalid frames fail all pending requests without automatic restart")
{
    for (const std::string mode : {"malformed", "oversized", "wrong-version", "unknown-id",
                                   "both", "bad-result", "bad-error", "bad-notification"}) {
        selectEngine(mode);
        nuski::EventLoop loop;
        EngineClient engine(loop);
        startReady(loop, engine);
        const std::string expected = mode == "oversized"
            ? "The Whodis engine returned a response that was too large."
            : "The Whodis engine returned invalid data.";
        std::set<std::string> failures;
        int unavailable = 0;
        auto failed = engine.requestFailed.connect([&](const auto& id, const auto&, const auto& error) {
            CHECK(error == expected);
            CHECK(failures.insert(id).second);
        });
        auto stopped = engine.engineUnavailable.connect([&](const auto& error) {
            CHECK(error == expected);
            ++unavailable;
        });
        const auto first = engine.request("parse");
        const auto second = engine.request("invalid");
        REQUIRE(waitUntil(loop, [&] { return unavailable != 0; }, 10000));
        CHECK(failures == (std::set<std::string>{first, second}));
        CHECK(!waitUntil(loop, [&] { return engine.isReady() || unavailable > 1; }, 75));
        CHECK(engine.protocolVersion() == 0);
        CHECK(loop.activeTimerCount() == 0);
        CHECK(loop.activeFdWatchCount() == 0);
    }
}

TEST_CASE("hello timeout, incompatible protocol and RPC rejection fail the handshake")
{
    const std::map<std::string, std::string> modes{
        {"silent", "The Whodis engine did not complete its handshake."},
        {"old", "GUI protocols 5\xE2\x80\x93" "6 are incompatible with engine protocol 4."},
        {"denied", "Access denied."},
    };
    for (const auto& [mode, expected] : modes) {
        selectEngine(mode);
        nuski::EventLoop loop;
        EngineClient engine(loop);
        if (mode == "silent")
            engine.setHandshakeTimeoutMsForTesting(75);
        int failures = 0;
        std::string unavailable;
        auto failed = engine.requestFailed.connect([&](const auto& id, const auto& method, const auto& message) {
            CHECK(id == "1");
            CHECK(method == "hello");
            CHECK(message == expected);
            ++failures;
        });
        auto stopped = engine.engineUnavailable.connect([&](const auto& message) { unavailable = message; });
        engine.start();
        REQUIRE(waitUntil(loop, [&] { return !unavailable.empty(); }, 3000));
        CHECK(unavailable == expected);
        CHECK(failures == 1);
        CHECK(!engine.isReady());
        CHECK(loop.activeTimerCount() == 0);
    }
}

TEST_CASE("three automatic restarts survive handshakes and the fourth crash stays down")
{
    selectEngine();
    nuski::EventLoop loop;
    EngineClient engine(loop);
    int readyCount = 0;
    int unavailableCount = 0;
    auto ready = engine.engineReady.connect([&](const auto&, int, const auto&) { ++readyCount; });
    auto unavailable = engine.engineUnavailable.connect([&](const auto& message) {
        CHECK(message == "The Whodis engine exited with code 1.");
        ++unavailableCount;
    });
    startReady(loop, engine);
    for (int crash = 1; crash <= 4; ++crash) {
        engine.request("crash");
        REQUIRE(waitUntil(loop, [&] { return unavailableCount == crash; }, 3000));
        if (crash < 4)
            REQUIRE(waitUntil(loop, [&] { return readyCount == crash + 1; }, 3000));
    }
    CHECK(!waitUntil(loop, [&] { return engine.isReady(); }, 250));
    CHECK(readyCount == 4);
    CHECK(unavailableCount == 4);
}

TEST_CASE("a missing executable reports the discovery error without starting a handshake")
{
    nuski::EventLoop loop;
    EngineClient engine(loop);
    engine.setEnginePathForTesting(selfPath / "missing");
    std::string unavailable;
    auto stopped = engine.engineUnavailable.connect([&](const auto& message) { unavailable = message; });
    engine.start();
    CHECK(unavailable == "The private whodis-gui-engine executable could not be found.");
    CHECK(!engine.isReady());
    CHECK(loop.activeTimerCount() == 0);
}

TEST_CASE("an immediate startup exit fails hello and restarts even if stdin breaks first")
{
    selectEngine("startup-crash");
    nuski::EventLoop loop;
    EngineClient engine(loop);
    int failures = 0;
    int exits = 0;
    auto failed = engine.requestFailed.connect([&](const auto& id, const auto& method, const auto& message) {
        CHECK(id == "1");
        CHECK(method == "hello");
        CHECK(message == "The Whodis engine exited with code 23.");
        ++failures;
    });
    auto stopped = engine.engineUnavailable.connect([&](const auto& message) {
        CHECK(message == "The Whodis engine exited with code 23.");
        ++exits;
    });
    engine.start();
    selectEngine("v5");
    REQUIRE(waitUntil(loop, [&] { return engine.protocolVersion() == 5; }, 3000));
    CHECK(exits == 1);
    CHECK(failures == 1);
}

TEST_CASE("a signaled crash drains progress and fails a queued write before restarting")
{
    selectEngine();
    nuski::EventLoop loop;
    EngineClient engine(loop);
    startReady(loop, engine);
    selectEngine("v5");
    bool drained = false;
    std::set<std::string> failures;
    int exits = 0;
    auto progress = engine.progressReceived.connect([&](const Object& request) {
        CHECK(JsonUtil::getString(request, "method") == "signal-crash");
        drained = true;
    });
    auto failed = engine.requestFailed.connect([&](const auto& id, const auto&, const auto& message) {
        CHECK(drained);
        CHECK(message == "The Whodis engine crashed.");
        CHECK(failures.insert(id).second);
    });
    auto stopped = engine.engineUnavailable.connect([&](const auto& message) {
        CHECK(message == "The Whodis engine crashed.");
        CHECK(failures.size() == 2);
        ++exits;
    });
    const auto first = engine.request("signal-crash");
    const auto second = engine.request("large", {{"payload", std::string(1024 * 1024, 'x')}});
    REQUIRE(waitUntil(loop, [&] { return engine.protocolVersion() == 5; }, 3000));
    CHECK(failures == (std::set<std::string>{first, second}));
    CHECK(exits == 1);
}

TEST_CASE("restarting inside requestFailed delivers every old failure without marking the new engine unavailable")
{
    selectEngine();
    nuski::EventLoop loop;
    EngineClient engine(loop);
    startReady(loop, engine);
    selectEngine("v5");
    std::set<std::string> failures;
    int unavailable = 0;
    auto failed = engine.requestFailed.connect([&](const auto& id, const auto&, const auto& message) {
        CHECK(message == "The Whodis engine exited with code 1.");
        CHECK(failures.insert(id).second);
        if (failures.size() == 1)
            engine.start();
    });
    auto stopped = engine.engineUnavailable.connect([&](const auto&) { ++unavailable; });
    const auto first = engine.requestDataStatus();
    const auto second = engine.request("crash");
    REQUIRE(waitUntil(loop, [&] { return engine.protocolVersion() == 5; }, 3000));
    CHECK(failures == (std::set<std::string>{first, second}));
    CHECK(unavailable == 0);
}

TEST_CASE("dispatch is deferred and a valid RPC error leaves the engine ready")
{
    selectEngine();
    nuski::EventLoop loop;
    EngineClient engine(loop);
    std::string expectedId;
    int failures = 0;
    auto failed = engine.requestFailed.connect([&](const auto& id, const auto& method, const auto& message) {
        CHECK(id == expectedId);
        CHECK(method == "fail");
        CHECK(message == (failures ? "failed" : "The Whodis engine is not running."));
        ++failures;
    });
    expectedId = engine.request("fail");
    CHECK(failures == 0);
    REQUIRE(waitUntil(loop, [&] { return failures == 1; }, 1000));
    startReady(loop, engine);
    expectedId = engine.request("fail");
    REQUIRE(waitUntil(loop, [&] { return failures == 2; }, 3000));
    CHECK(engine.isReady());
}

TEST_CASE("restart inside a callback discards trailing frames and deferred writes from the old child")
{
    selectEngine();
    nuski::EventLoop loop;
    EngineClient engine(loop);
    startReady(loop, engine);
    int stopped = 0;
    int staleItems = 0;
    int progress = 0;
    auto item = engine.itemReceived.connect([&](const auto&) { ++staleItems; });
    auto echo = engine.progressReceived.connect([&](const Object& obj) {
        CHECK(JsonUtil::getString(obj, "method") == "data.status");
        ++progress;
    });
    auto unavailable = engine.engineUnavailable.connect([&](const auto&) {
        if (++stopped == 1) {
            engine.request("stale-write");
            selectEngine("v5");
            engine.start();
        }
    });
    engine.request("stale");
    REQUIRE(waitUntil(loop, [&] { return engine.protocolVersion() == 5; }, 3000));
    CHECK(engine.requestDataStatus() == "5");
    REQUIRE(waitUntil(loop, [&] { return progress > 0; }, 3000));
    CHECK(stopped == 1);
    CHECK(staleItems == 0);
    CHECK(progress == 1);
}

TEST_CASE("destroying the client during engineReady suppresses subsequent signals and removes watches")
{
    selectEngine();
    nuski::EventLoop loop;
    auto engine = std::make_unique<EngineClient>(loop);
    int responses = 0;
    auto response = engine->responseReceived.connect([&](const auto&, const auto&, const auto&) { ++responses; });
    auto ready = engine->engineReady.connect([&](const auto&, int, const auto&) {
        engine->requestDataStatus();
        engine.reset();
    });
    engine->start();
    REQUIRE(waitUntil(loop, [&] { return !engine; }, 3000));
    loop.runOnce(10);
    CHECK(responses == 0);
    CHECK(loop.activeFdWatchCount() == 0);
    CHECK(loop.activeTimerCount() == 0);
}

TEST_CASE("transport drains both streams and detects exit after EOF")
{
    selectEngine("drain");
    nuski::EventLoop loop;
    ChildProcess child(loop);
    std::string out, err, error;
    bool finished = false;
    auto output = child.standardOutput.connect([&](std::string_view bytes) { out += bytes; });
    auto diagnostics = child.standardError.connect([&](std::string_view bytes) { err += bytes; });
    auto done = child.finished.connect([&](int code, bool crashed) {
        CHECK(!crashed);
        CHECK(code == 17);
        CHECK(out == std::string(256 * 1024, 'o'));
        CHECK(err == std::string(192 * 1024, 'e'));
        finished = true;
    });
    REQUIRE(child.start(selfPath, error));
    REQUIRE(waitUntil(loop, [&] { return finished; }, 3000));
    CHECK(loop.activeFdWatchCount() == 0);
    CHECK(loop.activeTimerCount() == 0);
}

TEST_CASE("a live child closing stdin can be destroyed inside communicationError")
{
    selectEngine("closed-input");
    nuski::EventLoop loop;
    auto child = std::make_unique<ChildProcess>(loop);
    std::string error;
    bool ready = false;
    auto output = child->standardOutput.connect([&](std::string_view) { ready = true; });
    auto failed = child->communicationError.connect([&](const auto&) {
        CHECK(child->inputClosed());
        child->kill();
        child.reset();
    });
    REQUIRE(child->start(selfPath, error));
    REQUIRE(waitUntil(loop, [&] { return ready; }, 3000));
    REQUIRE(child->write("request\n"));
    REQUIRE(waitUntil(loop, [&] { return !child; }, 3000));
    CHECK(loop.activeFdWatchCount() == 0);
    CHECK(loop.activeTimerCount() == 0);
}

#ifndef _WIN32
TEST_CASE("graceful stop lets the child write both output streams after stdin EOF")
{
    selectEngine("log-on-eof");
    nuski::EventLoop loop;
    ChildProcess child(loop);
    std::string error;
    REQUIRE(child.start(selfPath, error));
    CHECK(child.gracefulStop() == 0);
    CHECK(loop.activeFdWatchCount() == 0);
    CHECK(loop.activeTimerCount() == 0);
}

TEST_CASE("an automatically reaped child reports a lost status as a crash")
{
    selectEngine("startup-crash");
    nuski::EventLoop loop;
    struct sigaction ignore{}, previous{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    REQUIRE(sigaction(SIGCHLD, &ignore, &previous) == 0);
    struct RestoreSignal {
        struct sigaction action;
        ~RestoreSignal() { sigaction(SIGCHLD, &action, nullptr); }
    } restore{previous};
    ChildProcess child(loop);
    std::string error;
    bool finished = false;
    auto done = child.finished.connect([&](int code, bool crashed) {
        CHECK(code == -1);
        CHECK(crashed);
        finished = true;
    });
    REQUIRE(child.start(selfPath, error));
    REQUIRE(waitUntil(loop, [&] { return finished; }, 3000));
}
#endif

TEST_CASE("large writes survive partial transfers and the destructor cancels a blocked writer")
{
    nuski::EventLoop loop;
    const std::string payload(1024 * 1024, 'x');
    selectEngine();
    {
        EngineClient engine(loop);
        startReady(loop, engine);
        bool echoed = false;
        auto progress = engine.progressReceived.connect([&](const Object& message) {
            const auto* params = JsonUtil::getObject(message, "params");
            REQUIRE(params);
            CHECK(JsonUtil::getString(*params, "payload") == payload);
            echoed = true;
        });
        engine.request("large", {{"payload", payload}});
        REQUIRE(waitUntil(loop, [&] { return echoed; }, 3000));
    }

    selectEngine("stubborn");
    auto child = std::make_unique<ChildProcess>(loop);
    bool ready = false;
    auto output = child->standardOutput.connect([&](std::string_view) { ready = true; });
    std::string error;
    REQUIRE(child->start(selfPath, error));
    REQUIRE(waitUntil(loop, [&] { return ready; }, 3000));
    REQUIRE(child->write(payload));
    loop.runOnce(20);
    const auto start = std::chrono::steady_clock::now();
    child.reset();
    CHECK(std::chrono::steady_clock::now() - start < 3s);
    CHECK(loop.activeFdWatchCount() == 0);
    CHECK(loop.activeTimerCount() == 0);
}
} // namespace

int main()
{
#ifdef _WIN32
    wchar_t mode[64]{};
    const DWORD length = GetEnvironmentVariableW(L"WHODIS_TEST_ENGINE_MODE", mode, 64);
    if (length >= 64)
        return 2;
    if (length)
        return runTestEngine(std::filesystem::path(mode).string());
    std::wstring path(32768, L'\0');
    const DWORD size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!size || size >= path.size())
        return 2;
    path.resize(size);
    selfPath = path;
#else
    if (const auto* mode = std::getenv("WHODIS_TEST_ENGINE_MODE"); mode && *mode)
        return runTestEngine(mode);
#ifdef __APPLE__
    std::uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string path(size, '\0');
    if (_NSGetExecutablePath(path.data(), &size) != 0)
        return 2;
    selfPath = std::filesystem::canonical(path.c_str());
#else
    selfPath = std::filesystem::read_symlink("/proc/self/exe");
#endif
#endif
    return WhodisTest::runAllTests();
}
