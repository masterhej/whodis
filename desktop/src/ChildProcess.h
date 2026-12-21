#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include <nuski/core/event_loop.h>
#include <nuski/core/signal.h>

// One launch per instance. All public operations and signals run on the loop
// thread. Output views are valid for the duration of the signal.
class ChildProcess final : public nuski::WeakAnchor {
public:
    explicit ChildProcess(nuski::EventLoop& loop);
    ~ChildProcess();

    bool start(const std::filesystem::path& executable, std::string& error);
    bool write(std::string bytes);
    // A closed input may still have output and an exit status in flight.
    bool inputClosed() const;
    // Returns the exit code, or -1 if no normal exit status is available.
    int gracefulStop();
    void kill();

    nuski::Signal<std::string_view> standardOutput;
    nuski::Signal<std::string_view> standardError;
    nuski::Signal<const std::string&> communicationError;
    nuski::Signal<int, bool> finished; // exit code, crashed

private:
    struct Impl;
    nuski::EventLoop& loop_;
    std::shared_ptr<Impl> impl_;
    bool started_ = false;
};
