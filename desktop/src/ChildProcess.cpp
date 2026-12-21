#include "ChildProcess.h"

#include <array>
#include <chrono>
#include <deque>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <semaphore>
#include <vector>
#else
#include <cerrno>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <crt_externs.h>
#endif
#endif

namespace {
using namespace std::chrono_literals;
constexpr std::size_t maxQueuedBytes = 64 * 1024 * 1024;
using Buffer = std::array<char, 64 * 1024>;

struct WriteQueue {
    std::deque<std::string> frames;
    std::size_t bytes = 0;

    bool push(std::string frame)
    {
        if (frame.size() > maxQueuedBytes - bytes)
            return false;
        bytes += frame.size();
        frames.push_back(std::move(frame));
        return true;
    }
};

#ifndef _WIN32
// Move pipe ends out of the stdio range even if the GUI started with
// descriptors 0, 1 or 2 closed. Only the parent end is nonblocking.
void prepareDescriptor(int& fd, bool parent)
{
    if (fd <= STDERR_FILENO) {
        const int copy = fcntl(fd, F_DUPFD, STDERR_FILENO + 1);
        if (copy < 0)
            throw std::system_error(errno, std::generic_category());
        close(std::exchange(fd, copy));
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
        throw std::system_error(errno, std::generic_category());
    if (parent) {
        const int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
            throw std::system_error(errno, std::generic_category());
    }
}

struct Pipe {
    int parent = -1;
    int child = -1;
    nuski::EventLoop::FdWatchId watch = 0;

    void open(bool input)
    {
        int pair[2];
        if (pipe(pair) < 0)
            throw std::system_error(errno, std::generic_category());
        parent = pair[input ? 1 : 0];
        child = pair[input ? 0 : 1];
        prepareDescriptor(parent, true);
        prepareDescriptor(child, false);
    }

    void unwatch(nuski::EventLoop& loop)
    {
        if (watch)
            loop.removeFdWatch(std::exchange(watch, 0));
    }

    void reset(nuski::EventLoop& loop)
    {
        unwatch(loop);
        if (parent >= 0)
            close(std::exchange(parent, -1));
        closeChild();
    }

    void closeChild()
    {
        if (child >= 0)
            close(std::exchange(child, -1));
    }
};

pid_t spawn(const std::filesystem::path& path, const std::array<Pipe, 3>& pipes)
{
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error)
        throw std::system_error(error, std::generic_category());
    for (int i = 0; i < 3 && !error; ++i)
        error = posix_spawn_file_actions_adddup2(&actions, pipes[i].child, i);

    pid_t pid = -1;
    char* args[] = {const_cast<char*>(path.c_str()), nullptr};
#ifdef __APPLE__
    char** environment = *_NSGetEnviron();
#else
    char** environment = environ;
#endif
    if (!error)
        error = posix_spawn(&pid, path.c_str(), &actions, nullptr, args, environment);
    posix_spawn_file_actions_destroy(&actions);
    if (error)
        throw std::system_error(error, std::generic_category());
    return pid;
}

// Ignore only SIGPIPE raised by this write, preserving the application's
// signal dispositions and any SIGPIPE already pending on the loop thread.
ssize_t writePipe(int fd, std::string_view bytes)
{
    sigset_t mask, previous, pending;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    const int error = pthread_sigmask(SIG_BLOCK, &mask, &previous);
    if (error) {
        errno = error;
        return -1;
    }
    const bool alreadyPending = sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE);
    const auto count = ::write(fd, bytes.data(), bytes.size());
    const int saved = errno;
    if (count < 0 && saved == EPIPE && !alreadyPending
        && sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE)) {
        int signalNumber;
        sigwait(&mask, &signalNumber);
    }
    pthread_sigmask(SIG_SETMASK, &previous, nullptr);
    errno = saved;
    return count;
}
} // namespace

struct ChildProcess::Impl : std::enable_shared_from_this<Impl> {
    ChildProcess& owner;
    nuski::WeakRef<ChildProcess> ownerRef;
    nuski::EventLoop& loop;
    std::array<Pipe, 3> pipes;
    WriteQueue queue;
    std::size_t offset = 0;
    bool brokenPipePending = false;
    nuski::EventLoop::TimerId pollTimer = 0;
    pid_t pid = -1;
    int exitCode = -1;
    bool crashed = true;
    bool stopped = false;

    Impl(ChildProcess& process, nuski::EventLoop& eventLoop)
        : owner(process), ownerRef(process), loop(eventLoop) {}

    bool active() const { return !stopped && ownerRef.alive(); }

    // The loop only borrows the owner. Pin this launch during dispatch since
    // a signal handler can synchronously stop and destroy the owner.
    template<class Fn>
    auto guarded(Fn fn)
    {
        return [weak = ownerRef, fn] {
            weak.invoke([&](ChildProcess& child) {
                auto self = child.impl_->shared_from_this();
                if (self->active())
                    fn(*self);
            });
        };
    }

    void start(const std::filesystem::path& path)
    {
        for (int i = 0; i < 3; ++i)
            pipes[i].open(i == 0);
        pid = spawn(path, pipes);
        for (auto& channel : pipes)
            channel.closeChild();
        for (int i : {1, 2}) {
            pipes[i].watch = loop.addReadinessWatch(pipes[i].parent, nuski::ReadinessMask::Readable,
                guarded([i](Impl& self) { self.readChannel(i); }));
        }
        // A descendant can inherit both output pipes and delay EOF indefinitely.
        schedulePoll();
    }

    bool inputClosed() const { return pipes[0].parent < 0; }

    bool enqueue(std::string bytes)
    {
        auto& input = pipes[0];
        if (input.parent < 0 || !queue.push(std::move(bytes)))
            return false;
        if (!input.watch) {
            input.watch = loop.addReadinessWatch(input.parent, nuski::ReadinessMask::Writable,
                guarded([](Impl& self) { self.flush(); }));
        }
        return true;
    }

    void flush()
    {
        auto self = shared_from_this();
        auto& input = pipes[0];
        if (!self->active() || inputClosed())
            return;
        while (!queue.frames.empty()) {
            const auto bytes = std::string_view(queue.frames.front()).substr(offset);
            const auto count = writePipe(input.parent, bytes);
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return;
            if (count <= 0) {
                const int error = count == 0 ? EPIPE : errno;
                input.reset(loop);
                if (error == EPIPE) {
                    brokenPipePending = true;
                    pollExit();
                } else {
                    owner.communicationError.emit(std::generic_category().message(error));
                }
                return;
            }
            offset += count;
            if (offset == queue.frames.front().size()) {
                queue.bytes -= offset;
                offset = 0;
                queue.frames.pop_front();
            }
        }
        input.unwatch(loop);
    }

    void readChannel(int index)
    {
        auto self = shared_from_this();
        auto& channel = pipes[index];
        Buffer buffer;
        // Yield to timers and the other stream under sustained output.
        for (int batch = 0; batch < 32 && channel.parent >= 0; ++batch) {
            const auto count = read(channel.parent, buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (pid > 0)
                    return;
                // The process exited and no buffered bytes remain.
            } else if (count < 0) {
                const int error = errno;
                channel.reset(loop);
                owner.communicationError.emit(std::generic_category().message(error));
                return;
            } else if (count > 0) {
                auto& signal = index == 1 ? owner.standardOutput : owner.standardError;
                signal.emit({buffer.data(), static_cast<std::size_t>(count)});
                if (!self->active())
                    return;
                continue;
            }
            channel.reset(loop);
            if (pid > 0)
                pollExit();
            return;
        }
    }

    bool reap()
    {
        if (pid <= 0)
            return true;
        int status = 0;
        pid_t result;
        do {
            result = waitpid(pid, &status, WNOHANG);
        } while (result < 0 && errno == EINTR);
        if (result == pid) {
            crashed = !WIFEXITED(status);
            exitCode = crashed ? -1 : WEXITSTATUS(status);
        } else if (result < 0 && errno == ECHILD) {
            // Another reaper (or SIGCHLD disposition) consumed the status.
            crashed = true;
            exitCode = -1;
        } else {
            return false;
        }
        pid = -1;
        return true;
    }

    void schedulePoll()
    {
        const bool closing = inputClosed() || pipes[1].parent < 0 || pipes[2].parent < 0;
        pollTimer = loop.addTimer(closing ? 40 : 1000, false, guarded([](Impl& self) {
            self.pollTimer = 0;
            self.pollExit(true);
        }));
    }

    void pollExit(bool fromTimer = false)
    {
        auto self = shared_from_this();
        if (pollTimer)
            loop.cancelTimer(std::exchange(pollTimer, 0));
        if (!reap()) {
            // Pipe teardown can precede waitpid visibility. Give exit one
            // more poll before reporting a live child that closed stdin.
            schedulePoll();
            if (fromTimer && std::exchange(brokenPipePending, false))
                owner.communicationError.emit(std::generic_category().message(EPIPE));
            return;
        }
        pipes[0].reset(loop);
        for (int i : {1, 2}) {
            readChannel(i);
            if (!self->active())
                return;
        }
        if (pipes[1].parent >= 0 || pipes[2].parent >= 0) {
            schedulePoll();
            return;
        }
        stopped = true;
        owner.finished.emit(exitCode, crashed);
    }

    // There are no loop callbacks during shutdown. Keep large final writes
    // from blocking the child, but bound each pass so deadlines still apply.
    void discardOutput()
    {
        Buffer buffer;
        for (int i : {1, 2}) {
            const int fd = pipes[i].parent;
            if (fd < 0)
                continue;
            for (int batch = 0; batch < 32; ++batch) {
                if (read(fd, buffer.data(), buffer.size()) <= 0)
                    break;
            }
        }
    }

    bool waitFor(std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!reap()) {
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            discardOutput();
            std::this_thread::sleep_for(5ms);
        }
        return true;
    }

    int stop(bool graceful)
    {
        stopped = true;
        if (pollTimer)
            loop.cancelTimer(std::exchange(pollTimer, 0));
        for (auto& channel : pipes)
            channel.unwatch(loop);
        pipes[0].reset(loop);
        if (graceful && !waitFor(1000ms)) {
            ::kill(pid, SIGTERM);
            waitFor(500ms);
        }
        if (!reap()) {
            ::kill(pid, SIGKILL);
            waitFor(500ms);
        }
        pipes[1].reset(loop);
        pipes[2].reset(loop);
        return exitCode;
    }
};

#else
void checkWindows(BOOL success)
{
    if (!success)
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category());
}

struct Handle {
    HANDLE value = nullptr;

    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }

    void reset()
    {
        if (value)
            CloseHandle(std::exchange(value, nullptr));
    }
};

struct Attributes {
    std::vector<unsigned char> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;

    Attributes()
    {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        storage.resize(size);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        checkWindows(InitializeProcThreadAttributeList(list, 1, 0, &size));
    }

    ~Attributes() { DeleteProcThreadAttributeList(list); }
};

// Duplicate the worker's native handle on the worker itself, independent of
// how the C++ library represents std::thread::native_handle_type.
struct PipeWorker {
    Handle pipe;
    Handle threadHandle;
    std::thread worker;
    std::mutex mutex;
    std::condition_variable changed;
    bool started = false;
    bool done = false;
    DWORD error = ERROR_SUCCESS;

    template<class Fn>
    void start(Fn fn)
    {
        worker = std::thread([this, fn] {
            {
                std::lock_guard lock(mutex);
                if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                     &threadHandle.value, 0, FALSE, DUPLICATE_SAME_ACCESS))
                    error = GetLastError();
                started = true;
            }
            changed.notify_one();
            if (!error)
                fn(pipe.value);
            pipe.reset();
            {
                std::lock_guard lock(mutex);
                done = true;
            }
            changed.notify_one();
        });
        std::unique_lock lock(mutex);
        changed.wait(lock, [this] { return started; });
        if (error)
            throw std::system_error(static_cast<int>(error), std::system_category());
    }

    void cancelAndJoin()
    {
        if (!worker.joinable()) {
            pipe.reset();
            return;
        }
        std::unique_lock lock(mutex);
        // Repeat cancellation if the worker was just entering ReadFile/WriteFile.
        while (!done) {
            if (threadHandle.value)
                CancelSynchronousIo(threadHandle.value);
            changed.wait_for(lock, 5ms);
        }
        lock.unlock();
        worker.join();
    }
};

HANDLE launchProcess(const std::filesystem::path& path, std::array<PipeWorker, 3>& workers)
{
    std::array<Handle, 3> ends;
    HANDLE child[3]{};
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    for (int i = 0; i < 3; ++i) {
        auto& parent = workers[i].pipe.value;
        auto& end = ends[i].value;
        checkWindows(CreatePipe(i == 0 ? &end : &parent, i == 0 ? &parent : &end, &security, 0));
        checkWindows(SetHandleInformation(parent, HANDLE_FLAG_INHERIT, 0));
        child[i] = end;
    }

    Attributes attributes;
    checkWindows(UpdateProcThreadAttribute(attributes.list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                           child, sizeof(child), nullptr, nullptr));
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child[0];
    startup.StartupInfo.hStdOutput = child[1];
    startup.StartupInfo.hStdError = child[2];
    startup.lpAttributeList = attributes.list;
    PROCESS_INFORMATION process{};
    auto command = L"\"" + path.wstring() + L"\"";
    checkWindows(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, TRUE,
                                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                                &startup.StartupInfo, &process));
    CloseHandle(process.hThread);
    return process.hProcess;
}
} // namespace

struct ChildProcess::Impl : std::enable_shared_from_this<Impl> {
    ChildProcess& owner;
    nuski::EventLoop::Poster poster;
    nuski::WeakRef<ChildProcess> ownerRef;
    Handle process;
    std::array<PipeWorker, 3> workers;
    std::thread waiter;
    std::atomic<bool> stopping = false;
    std::mutex queueMutex;
    std::condition_variable queued;
    bool writeClosed = false;
    WriteQueue queue;
    std::counting_semaphore<32> readSlots{32};
    int openReaders = 2;
    bool exited = false;
    DWORD exitCode = 0;

    Impl(ChildProcess& child, nuski::EventLoop& loop)
        : owner(child), poster(loop.poster()), ownerRef(child) {}

    template<class Fn>
    bool post(Fn fn)
    {
        return poster.post(ownerRef, [fn = std::move(fn)](ChildProcess& child) {
            auto self = child.impl_->shared_from_this();
            if (!self->stopping && self->ownerRef.alive())
                fn(*self);
        });
    }

    void start(const std::filesystem::path& path)
    {
        process.value = launchProcess(path, workers);
        auto self = shared_from_this();
        workers[0].start([self](HANDLE pipe) { self->writeFrames(pipe); });
        for (int i : {1, 2})
            workers[i].start([self, i](HANDLE pipe) { self->readChannel(pipe, i); });
        waiter = std::thread([self] { self->waitForExit(); });
    }

    void waitForExit()
    {
        while (!stopping) {
            if (WaitForSingleObject(process.value, 50) == WAIT_TIMEOUT)
                continue;
            closeWriter();
            DWORD code = 0;
            if (!GetExitCodeProcess(process.value, &code)) {
                if (!stopping)
                    reportError(GetLastError());
                return;
            }
            post([code](Impl& launch) {
                launch.exited = true;
                launch.exitCode = code;
                launch.maybeFinish();
            });
            return;
        }
    }

    void maybeFinish()
    {
        auto self = shared_from_this();
        if (self->exited && !openReaders)
            owner.finished.emit(static_cast<int>(exitCode), exitCode >= 0xC0000000UL);
    }

    void reportError(DWORD error)
    {
        post([error](Impl& launch) {
            launch.owner.communicationError.emit(std::system_category().message(static_cast<int>(error)));
        });
    }

    void readChannel(HANDLE pipe, int index)
    {
        auto self = shared_from_this();
        Buffer buffer;
        while (!self->stopping) {
            DWORD count = 0;
            if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) {
                const auto error = GetLastError();
                if (error != ERROR_BROKEN_PIPE && !stopping)
                    reportError(error);
                break;
            }
            if (!count)
                break;
            // Bound buffered posts even if the UI is busy parsing a large frame.
            while (!readSlots.try_acquire_for(10ms)) {
                if (stopping)
                    return;
            }
            if (!post([index, data = std::string(buffer.data(), count)](Impl& launch) {
                    launch.readSlots.release();
                    auto& child = launch.owner;
                    (index == 1 ? child.standardOutput : child.standardError).emit(data);
                }))
                return;
        }
        post([](Impl& launch) {
            --launch.openReaders;
            launch.maybeFinish();
        });
    }

    bool inputClosed()
    {
        std::lock_guard lock(queueMutex);
        return writeClosed;
    }

    void closeWriter()
    {
        std::lock_guard lock(queueMutex);
        writeClosed = true;
        queued.notify_one();
    }

    bool enqueue(std::string bytes)
    {
        std::lock_guard lock(queueMutex);
        if (stopping || writeClosed || !queue.push(std::move(bytes)))
            return false;
        queued.notify_one();
        return true;
    }

    DWORD writeFrame(HANDLE pipe, std::string_view remaining)
    {
        while (!remaining.empty() && !stopping) {
            DWORD count = 0;
            if (!WriteFile(pipe, remaining.data(), static_cast<DWORD>(remaining.size()), &count, nullptr))
                return GetLastError();
            if (!count)
                return ERROR_NO_DATA;
            remaining.remove_prefix(count);
        }
        return ERROR_SUCCESS;
    }

    void writeFrames(HANDLE pipe)
    {
        std::unique_lock lock(queueMutex);
        while (!stopping && !writeClosed) {
            queued.wait(lock, [this] { return stopping || writeClosed || !queue.frames.empty(); });
            if (stopping || writeClosed)
                return;
            auto frame = std::move(queue.frames.front());
            queue.frames.pop_front();
            lock.unlock();
            const DWORD error = writeFrame(pipe, frame);
            if (error) {
                closeWriter();
                if (stopping)
                    return;
                // Process teardown can close stdin just before the process
                // becomes signaled. Only the writer thread waits for this race.
                if ((error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA)
                    && (WaitForSingleObject(process.value, 0) == WAIT_OBJECT_0
                        || WaitForSingleObject(process.value, 40) == WAIT_OBJECT_0))
                    return;
                if (!stopping)
                    reportError(error);
                return;
            }
            lock.lock();
            queue.bytes -= frame.size();
        }
    }

    int stop(bool graceful)
    {
        {
            std::lock_guard lock(queueMutex);
            stopping = true;
            writeClosed = true;
        }
        queued.notify_all();
        workers[0].cancelAndJoin();
        if (process.value && WaitForSingleObject(process.value, graceful ? 1000 : 0) == WAIT_TIMEOUT) {
            TerminateProcess(process.value, 1);
            if (WaitForSingleObject(process.value, 500) == WAIT_TIMEOUT && graceful) {
                TerminateProcess(process.value, 1);
                WaitForSingleObject(process.value, 500);
            }
        }
        workers[1].cancelAndJoin();
        workers[2].cancelAndJoin();
        if (waiter.joinable())
            waiter.join();
        DWORD code = 0;
        if (!process.value || WaitForSingleObject(process.value, 0) != WAIT_OBJECT_0
            || !GetExitCodeProcess(process.value, &code) || code >= 0xC0000000UL)
            return -1;
        return static_cast<int>(code);
    }
};
#endif

ChildProcess::ChildProcess(nuski::EventLoop& loop) : loop_(loop) {}

ChildProcess::~ChildProcess()
{
    gracefulStop();
}

bool ChildProcess::start(const std::filesystem::path& executable, std::string& error)
{
    if (std::exchange(started_, true)) {
        error = "Child process already started.";
        return false;
    }
    impl_ = std::make_shared<Impl>(*this, loop_);
    try {
        impl_->start(std::filesystem::absolute(executable));
        return true;
    } catch (const std::system_error& ex) {
        error = ex.what();
        kill();
        return false;
    }
}

bool ChildProcess::write(std::string bytes)
{
    return impl_ && (bytes.empty() || impl_->enqueue(std::move(bytes)));
}

bool ChildProcess::inputClosed() const
{
    return !impl_ || impl_->inputClosed();
}

int ChildProcess::gracefulStop()
{
    detachLifetime();
    auto impl = std::move(impl_);
    return impl ? impl->stop(true) : -1;
}

void ChildProcess::kill()
{
    detachLifetime();
    if (impl_) {
        impl_->stop(false);
        impl_.reset();
    }
}
