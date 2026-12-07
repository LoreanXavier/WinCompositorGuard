// Exercise the real engine and handoff helpers without starting the daemon or installer.
#define WCG_AFFINITY_LIFECYCLE_TEST
#include "../src/main.cpp"
#include <stdexcept>

namespace {

constexpr DWORD waitMs = 5000;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

class Child {
public:
    explicit Child(const std::wstring& args)
        : process_(nullptr, CloseHandle), thread_(nullptr, CloseHandle) {
        const auto image = get_self_exe_path();
        std::wstring command = L"\"" + image + L"\" " + args;
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION process{};
        check(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &startup, &process), "create disposable child");
        process_.reset(process.hProcess);
        thread_.reset(process.hThread);
        pid = process.dwProcessId;
    }

    ~Child() {
        if (WaitForSingleObject(process_.get(), 0) == WAIT_TIMEOUT) {
            TerminateProcess(process_.get(), 1);
            WaitForSingleObject(process_.get(), waitMs);
        }
    }

    HANDLE handle() const { return process_.get(); }
    HANDLE primary_thread() const { return thread_.get(); }
    uint32_t pid = 0;

private:
    UniqueHandle process_;
    UniqueHandle thread_;
};

struct TestMasks {
    DWORD_PTR reserved;
    DWORD_PTR oneWorkloadCpu;
    DWORD_PTR otherWorkloadCpu;

    DWORD_PTR workload() const { return oneWorkloadCpu | otherWorkloadCpu; }
    DWORD_PTR baseline() const { return reserved | oneWorkloadCpu; }

    CpuTopology topology() const {
        CpuTopology topo;
        topo.fullMask = reserved | workload();
        topo.interactiveLaneMask = reserved;
        topo.workloadLaneMask = workload();
        return topo;
    }
};

DWORD_PTR read_mask(HANDLE process) {
    DWORD_PTR current = 0, system = 0;
    check(GetProcessAffinityMask(process, &current, &system), "query disposable process affinity");
    return current;
}

void set_mask(const Child& child, DWORD_PTR mask) {
    check(SetProcessAffinityMask(child.handle(), mask), "set disposable process affinity");
}

GuardConfig test_config() {
    // GuardConfig contains an atomic and is non-copyable.
    return GuardConfig{
        .autoHealDwm = false,
        .neutralizeRunawayPrio15 = false,
        .enforceGpuPriorities = false,
        .protectShellAndHooks = false,
        .throttleCompilers = false,
    };
}

using Samples = std::unordered_map<uint32_t, ProcSample>;

ProcSample sample_for(uint32_t pid) {
    NtScanner scanner;
    auto samples = scanner.snapshot();
    check(samples.count(pid) == 1, "disposable child present in production snapshot");
    auto sample = std::move(samples.at(pid));
    sample.privateBytes = 1024ULL * 1024 * 1024;
    return sample;
}

void test_shutdown_resume() {
    auto cfg = test_config();
    cfg.paused.store(true);
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, TRUE, nullptr), CloseHandle);
    check(!!shutdown, "create signalled resume shutdown event");
    StabilityEngine engine(cfg, CpuTopology{}, false, shutdown.get());

    check(!engine.set_paused(false), "resume accepted a pending shutdown");
    check(cfg.paused.load(), "pending shutdown left enforcement unpaused");
    check(ResetEvent(shutdown.get()), "clear resume shutdown event");
    check(engine.set_paused(false) && !cfg.paused.load(), "resume failed without a pending shutdown");
}

void test_shutdown_step(const TestMasks& masks) {
    Child workload(L"idle");
    set_mask(workload, masks.baseline());
    const Samples samples{{workload.pid, sample_for(workload.pid)}};
    auto cfg = test_config();
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, TRUE, nullptr), CloseHandle);
    check(!!shutdown, "create signalled step shutdown event");
    const auto topo = masks.topology();
    StabilityEngine engine(cfg, topo, false, shutdown.get());

    check(!cfg.paused.load(), "step shutdown check requires unpaused enforcement");
    engine.step(samples, samples, 1.0);
    check(read_mask(workload.handle()) == masks.baseline(), "step changed affinity during shutdown");
    check(engine.total_affinity_isolated() == 0, "step acquired affinity ownership during shutdown");
    check(ResetEvent(shutdown.get()), "clear step shutdown event");
    engine.step(samples, samples, 1.0);
    check(read_mask(workload.handle()) == masks.oneWorkloadCpu &&
          engine.total_affinity_isolated() == 1, "step did not isolate the eligible workload without shutdown");
}

ProcSample compositor_sample(const Child& child) {
    auto sample = sample_for(child.pid);
    sample.lowerName = L"dwm.exe";
    return sample;
}

void test_auto_pause(const TestMasks& masks) {
    Child workload(L"idle");
    Child trigger(L"idle");
    set_mask(workload, masks.baseline());
    Samples samples{{workload.pid, sample_for(workload.pid)}};
    auto cfg = test_config();
    cfg.autoPauseProcs.insert(L"renderer.exe");
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create auto-pause shutdown event");
    StabilityEngine engine(cfg, masks.topology(), false, shutdown.get());

    engine.step(samples, samples, 1.0);
    check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "fixture did not acquire an affinity mask");
    auto renderer = sample_for(trigger.pid);
    renderer.name = L"Renderer.exe";
    renderer.lowerName = L"renderer.exe";
    samples.emplace(trigger.pid, std::move(renderer));
    engine.step(samples, samples, 1.0);
    check(cfg.paused.load() && engine.is_auto_paused() && read_mask(workload.handle()) == masks.baseline(),
          "auto-pause did not restore the workload mask");

    samples.erase(trigger.pid);
    check(SetEvent(shutdown.get()), "signal shutdown before auto-resume");
    engine.step(samples, samples, 1.0);
    check(cfg.paused.load() && read_mask(workload.handle()) == masks.baseline(), "auto-resumed during shutdown");
    check(ResetEvent(shutdown.get()), "clear shutdown for auto-resume");
    engine.step(samples, samples, 1.0);
    check(!cfg.paused.load() && !engine.is_auto_paused() && read_mask(workload.handle()) == masks.oneWorkloadCpu,
          "enforcement did not resume after the configured trigger exited");
}

class AutoHealTest {
public:
    AutoHealTest() {
        check(!!shutdown, "create auto-heal shutdown event");
        cfg.autoHealDwm = true;
        cfg.dwmHealSeconds = 0.01;
        engine.use_dwm_test_snapshot(snapshot);

        const auto thread = child.primary_thread();
        const auto tid = GetThreadId(thread);
        FILETIME created{}, exited{}, kernel{}, user{};
        check(tid && GetThreadTimes(thread, &created, &exited, &kernel, &user),
              "read disposable compositor's primary thread identity");
        cpu = {{dwm_identity(snapshot.at(child.pid)), tid, filetime_ticks(created)}, 95.0};
    }

    void observe() {
        const double previousTick = qpc_now_ms();
        while (qpc_now_ms() == previousTick) SwitchToThread();
        observe(qpc_now_ms());
    }

    void observe(double startMs) {
        // Timestamp non-overlapping probe windows in the same clock domain as the
        // engine. Each window exceeds the recovery threshold, independent of timer granularity.
        const double endMs = startMs + 20.0;
        while (qpc_now_ms() < endMs) Sleep(1);
        engine.observe_dwm(cpu, stats, startMs, endMs);
    }

    void expect_no_recovery(const char* message) {
        // The attempt is logged synchronously, even if a later termination guard blocks it.
        for (const auto& entry : engine.logs_copy()) {
            check(!entry.message.starts_with("AUTO-HEAL:"), message);
        }
        check(WaitForSingleObject(child.handle(), 0) == WAIT_TIMEOUT, message);
    }

    void expect_restart() {
        observe();
        check(WaitForSingleObject(child.handle(), waitMs) == WAIT_OBJECT_0,
              "consecutive fresh observations did not restart the disposable compositor");
        DWORD exitCode = 0;
        check(GetExitCodeProcess(child.handle(), &exitCode) && exitCode == 0,
              "disposable compositor did not exit via clean recovery");
    }

    Child child{L"idle"};
    Samples snapshot{{child.pid, compositor_sample(child)}};
    GuardConfig cfg = test_config();
    UniqueHandle shutdown{CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle};
    StabilityEngine engine{cfg, CpuTopology{}, true, shutdown.get()};

private:
    DwmCpu cpu{};
    const CompositorStats stats{.dwmHz = 10.0, .dwmTargetHz = 60.0, .valid = true};
};

void test_observe_dwm() {
    if (!current_interactive_session()) {
        std::cout << "Skipping DWM auto-heal checks in session 0.\n";
        return;
    }
    {
        AutoHealTest test;
        test.observe();
        test.expect_no_recovery("one observation triggered auto-heal");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        test.observe();
        check(test.engine.set_paused(true), "pause with a pending auto-heal streak");
        test.observe();
        test.observe();
        test.expect_no_recovery("DWM auto-heal attempted recovery while paused");
        check(test.engine.set_paused(false), "resume after blocked auto-heal");
        test.observe();
        test.expect_no_recovery("an observation before resume contributed to auto-heal");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        test.observe();
        check(test.engine.set_paused(true) && test.engine.set_paused(false), "pause and immediately resume");
        test.observe();
        test.expect_no_recovery("pause and resume retained the earlier auto-heal streak");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        check(test.engine.set_paused(true), "pause before a probe starts");
        const double pausedStartMs = qpc_now_ms();
        check(test.engine.set_paused(false), "resume during the probe");
        test.observe(pausedStartMs);
        test.observe();
        test.expect_no_recovery("a probe started while paused contributed to auto-heal after resume");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        // A probe that started before the manual restart arrives after it.
        const double oldStartMs = qpc_now_ms() - 1.0;
        // Temporarily remove the only candidate so manual recovery can't end the test.
        auto candidate = test.snapshot.extract(test.child.pid);
        check(test.engine.restart_dwm_cleanly() == DwmRestart::NotFound, "manual restart with no candidate");
        test.snapshot.insert(std::move(candidate));
        test.observe(oldStartMs);
        test.observe();
        test.expect_no_recovery("a probe started before manual restart contributed to auto-heal");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        test.observe();
        test.cfg.monitorOnly = true;
        test.observe();
        test.observe();
        test.expect_no_recovery("DWM auto-heal attempted recovery in monitor-only mode");
        test.cfg.monitorOnly = false;
        test.observe();
        test.expect_no_recovery("monitor-only observations contributed to auto-heal");
        test.expect_restart();
    }
    {
        AutoHealTest test;
        test.observe();
        check(SetEvent(test.shutdown.get()), "signal shutdown before auto-heal observations");
        test.observe();
        test.observe();
        test.expect_no_recovery("DWM auto-heal attempted recovery during shutdown");
        check(ResetEvent(test.shutdown.get()), "clear auto-heal shutdown event");
        test.observe();
        test.expect_no_recovery("shutdown observations contributed to auto-heal");
        test.expect_restart();
    }
}

void test_affinity(const TestMasks& masks) {
    Child workload(L"idle");
    auto cfg = test_config();
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(static_cast<bool>(shutdown), "create disposable shutdown event");
    StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
    Samples samples{{workload.pid, sample_for(workload.pid)}};
    auto step = [&] { engine.step(samples, samples, 1.0); };

    for (auto unchanged : {masks.oneWorkloadCpu, masks.workload(), masks.reserved}) {
        set_mask(workload, unchanged);
        step();
        check(engine.total_affinity_isolated() == 0, "no-op recorded as an owned affinity");
        check(engine.set_paused(true), "pause with unchanged masks");
        check(read_mask(workload.handle()) == unchanged, "no-op or disjoint mask changed");
        check(engine.set_paused(false), "resume after no-op");
    }

    set_mask(workload, masks.baseline());
    ++samples.at(workload.pid).creationTime;
    step();
    check(read_mask(workload.handle()) == masks.baseline(), "stale PID snapshot affected another process");
    --samples.at(workload.pid).creationTime;

    // The restart targets our second disposable child, using the same restart entry point as the tray.
    ProcessSamples dwmSamples;
    engine.use_dwm_test_snapshot(dwmSamples);
    {
        Child compositor(L"idle");
        auto compositorSample = compositor_sample(compositor);
        samples.emplace(compositor.pid, compositorSample);
        check(engine.restart_dwm_cleanly() == DwmRestart::NotFound, "missing local compositor did not report not-found");
        auto& candidate = dwmSamples.emplace(compositor.pid, std::move(compositorSample)).first->second;
        set_mask(compositor, masks.baseline());
        step();
        check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "workload restriction widened");
        check(read_mask(compositor.handle()) == masks.reserved, "compositor lane was not applied");
        if (candidate.sessionId != 0) {
            ++candidate.creationTime;
            check(engine.restart_dwm_cleanly() == DwmRestart::Failed, "identity mismatch was not reported as a failure");
            --candidate.creationTime;
            check(SetEvent(shutdown.get()), "signal shutdown before requesting recovery");
            check(engine.restart_dwm_cleanly() == DwmRestart::Failed, "recovery ignored pending shutdown");
            check(WaitForSingleObject(compositor.handle(), 0) == WAIT_TIMEOUT, "shutdown let recovery terminate the stand-in");
            check(ResetEvent(shutdown.get()), "reset disposable shutdown event");
            check(engine.restart_dwm_cleanly() == DwmRestart::Restarted, "restart disposable compositor stand-in");
            check(WaitForSingleObject(compositor.handle(), waitMs) == WAIT_OBJECT_0, "stand-in exited");
        } else {
            check(engine.restart_dwm_cleanly() == DwmRestart::NotFound, "session 0 was eligible for recovery");
            std::cout << "Compositor restart requires an interactive session. Checking ownership after stand-in exit.\n";
        }
        samples.erase(compositor.pid);
    }
    engine.step(samples, {}, 1.0);
    check(engine.total_affinity_isolated() == 1, "restart or incomplete scan discarded live ownership");
    check(engine.set_paused(true), "restore after restart and incomplete scan");
    check(read_mask(workload.handle()) == masks.baseline(), "original restricted mask was not restored");
    step();
    check(read_mask(workload.handle()) == masks.baseline(), "worker changed affinity while paused");

    check(engine.set_paused(false), "resume after successful restore");
    step();
    set_mask(workload, masks.otherWorkloadCpu);
    check(engine.set_paused(true), "pause after external affinity edit");
    check(read_mask(workload.handle()) == masks.otherWorkloadCpu, "restore overwrote an external affinity edit");
}

std::wstring wide_arg(const std::string& value) {
    return {value.begin(), value.end()};
}

struct TestLifecycleNames {
    explicit TestLifecycleNames(const std::wstring& prefix)
        : gate(prefix + L"-maintenance"), publication(prefix + L"-publication"),
          daemon(prefix + L"-mutex"), request(prefix + L"-shutdown") {}

    LifecycleNames get() const {
        return {gate.c_str(), publication.c_str(), daemon.c_str(), request.c_str()};
    }

    std::wstring gate, publication, daemon, request;
};

std::wstring test_prefix(const std::wstring& label) {
    return L"Local\\WcgAffinityTest-" + std::to_wstring(GetCurrentProcessId()) + L"-" + label;
}

int run_peer(const std::string& mode, const std::wstring& prefix, uint32_t workloadPid, DWORD_PTR lane) {
    const TestLifecycleNames testNames(prefix);
    const auto names = testNames.get();
    UniqueHandle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L"-ready").c_str()), CloseHandle);
    check(!!ready, "open peer ready event");
    if (mode == "legacy") {
        UniqueHandle lease(CreateMutexW(nullptr, TRUE, names.daemon), CloseHandle);
        check(lease && GetLastError() != ERROR_ALREADY_EXISTS, "legacy stand-in owns its daemon mutex");
        check(SetEvent(ready.get()), "publish legacy stand-in readiness");
        Sleep(INFINITE);
        return 0;
    }

    DaemonRegistration registration(names);
    check(registration.start() == DaemonStart::Ready, "stand-in published its shutdown channel");
    auto cfg = test_config();
    CpuTopology topo{};
    topo.workloadLaneMask = lane;
    StabilityEngine engine(cfg, topo, false);
    if (mode == "cooperative" || mode == "crash") {
        Samples samples{{workloadPid, sample_for(workloadPid)}};
        engine.step(samples, samples, 1.0);
        check(engine.total_affinity_isolated() == 1, "stand-in applied workload affinity");
    }
    check(SetEvent(ready.get()), "publish peer readiness");
    check(WaitForSingleObject(registration.request(), waitMs) == WAIT_OBJECT_0, "peer received shutdown request");
    if (mode == "blocked") {
        UniqueHandle exitAllowed(OpenEventW(SYNCHRONIZE, FALSE, (prefix + L"-allow-exit").c_str()), CloseHandle);
        check(exitAllowed && WaitForSingleObject(exitAllowed.get(), waitMs) == WAIT_OBJECT_0,
              "wait for permission to finish handoff");
    }
    if (mode == "stalled") Sleep(INFINITE);
    if (mode == "crash") ExitProcess(1);
    check(engine.set_paused(true), "peer restored affinities before releasing mutex");
    return 0;
}

void test_handoff(const TestMasks& masks, const std::wstring& mode, MaintenanceAccess expected) {
    Child workload(L"idle");
    set_mask(workload, masks.baseline());

    const auto prefix = test_prefix(mode);
    const TestLifecycleNames testNames(prefix);
    const auto names = testNames.get();
    UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, (prefix + L"-ready").c_str()), CloseHandle);
    check(!!ready, "create peer ready event");
    Child peer(mode + L" " + prefix + L" " + std::to_wstring(workload.pid) +
               L" " + std::to_wstring(masks.workload()));
    check(WaitForSingleObject(ready.get(), waitMs) == WAIT_OBJECT_0, "wait for disposable peer readiness");
    if (mode == L"cooperative" || mode == L"crash") {
        check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "peer owned a changed mask");
    }

    NamedMutex maintenance(names.maintenance);
    NamedMutex daemon(names.daemon);
    const DWORD timeout = mode == L"stalled" ? 50 : waitMs;
    check(acquire_daemon_for_maintenance(maintenance, daemon, names, timeout) == expected,
          "unexpected maintenance result");
    const auto expectedMask = mode == L"crash" ? masks.oneWorkloadCpu : masks.baseline();
    check(read_mask(workload.handle()) == expectedMask, "incorrect workload affinity after handoff");
    if (mode == L"cooperative") {
        DWORD result = WAIT_FAILED;
        std::thread waiter([&] {
            NamedMutex competitor(names.daemon);
            result = competitor.acquire(0);
        });
        waiter.join();
        check(result == WAIT_TIMEOUT, "maintenance did not own mutex");
    }
    if (mode == L"legacy" || mode == L"stalled") {
        check(WaitForSingleObject(peer.handle(), 0) == WAIT_TIMEOUT, "failed handoff terminated the predecessor");
    }
}

void test_concurrent_handoff() {
    const auto prefix = test_prefix(L"concurrent");
    const TestLifecycleNames testNames(prefix);
    const auto names = testNames.get();
    UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, (prefix + L"-ready").c_str()), CloseHandle);
    UniqueHandle allowExit(CreateEventW(nullptr, TRUE, FALSE, (prefix + L"-allow-exit").c_str()), CloseHandle);
    check(ready && allowExit, "create predecessor control events");
    Child predecessor(L"blocked " + prefix + L" 0 0");
    check(WaitForSingleObject(ready.get(), waitMs) == WAIT_OBJECT_0, "wait for predecessor readiness");
    UniqueHandle stale(OpenEventW(SYNCHRONIZE, FALSE, names.shutdown), CloseHandle);
    check(!!stale, "retain a handle to the predecessor's event");
    auto first = MaintenanceAccess::Unavailable;
    std::jthread maintainer([&] {
        NamedMutex maintenance(names.maintenance);
        NamedMutex daemon(names.daemon);
        first = acquire_daemon_for_maintenance(maintenance, daemon, names, waitMs);
    });
    check(WaitForSingleObject(stale.get(), waitMs) == WAIT_OBJECT_0, "first maintenance signaled the predecessor");
    {
        NamedMutex secondGate(names.maintenance);
        NamedMutex secondDaemon(names.daemon);
        check(acquire_daemon_for_maintenance(secondGate, secondDaemon, names, 0) == MaintenanceAccess::Unavailable,
              "overlapping maintenance was mistaken for a legacy daemon");
        DaemonRegistration earlyStart(names);
        check(earlyStart.start(nullptr, 0) == DaemonStart::Failed, "startup bypassed active maintenance");
        check(set_tray_autostart(true, names, [] { return true; }) != nullptr,
              "tray autostart bypassed active maintenance");
    }
    check(SetEvent(allowExit.get()), "allow predecessor to complete handoff");
    maintainer.join();
    check(first == MaintenanceAccess::Ready, "first maintenance acquired a clean handoff");
    check(WaitForSingleObject(predecessor.handle(), waitMs) == WAIT_OBJECT_0, "predecessor exited");
    check(WaitForSingleObject(stale.get(), 0) == WAIT_OBJECT_0, "predecessor's stop signal is still set");

    check(ResetEvent(ready.get()), "reset peer ready event for replacement");
    Child replacement(L"concurrent " + prefix + L" 0 0");
    check(WaitForSingleObject(ready.get(), waitMs) == WAIT_OBJECT_0, "a retained event prevented replacement startup");
    check(WaitForSingleObject(stale.get(), 0) == WAIT_TIMEOUT, "replacement inherited a stale stop request");
    check(WaitForSingleObject(replacement.handle(), 0) == WAIT_TIMEOUT, "replacement stopped before a new request");
    NamedMutex maintenance(names.maintenance);
    NamedMutex daemon(names.daemon);
    check(acquire_daemon_for_maintenance(maintenance, daemon, names, waitMs) == MaintenanceAccess::Ready,
          "second maintenance reached the replacement");
    check(WaitForSingleObject(replacement.handle(), waitMs) == WAIT_OBJECT_0, "replacement handled its own request");
}

void test_publication_and_scheduled_start() {
    const TestLifecycleNames testNames(test_prefix(L"publication"));
    const auto names = testNames.get();
    {
        NamedMutex publication(names.publication);
        NamedMutex owner(names.daemon);
        check(publication.acquire(0) == WAIT_OBJECT_0, "take publication lock");
        check(owner.acquire(0) == WAIT_OBJECT_0, "take daemon lease in a publication transition");
        // Model the point in teardown where the event has closed and the lease
        // has not yet been released. Maintenance must return busy, not legacy.
        auto access = MaintenanceAccess::Ready;
        std::thread waiter([&] {
            NamedMutex gate(names.maintenance);
            NamedMutex daemon(names.daemon);
            access = acquire_daemon_for_maintenance(gate, daemon, names, 0);
        });
        waiter.join();
        check(access == MaintenanceAccess::Unavailable, "teardown was mistaken for a legacy daemon");
    }
    {
        DaemonRegistration pending(names);
        check(pending.start([] { return false; }) == DaemonStart::TaskMissing,
              "scheduled start survived the task being removed");
        NamedMutex gate(names.maintenance);
        NamedMutex daemon(names.daemon);
        check(acquire_daemon_for_maintenance(gate, daemon, names, 0) == MaintenanceAccess::Ready,
              "a skipped scheduled start still took the daemon lease");
    }
    DaemonRegistration pending(names);
    check(pending.start([] { return true; }) == DaemonStart::Ready, "scheduled startup could not publish");
}

void test_child_status() {
    const auto self = get_self_exe_path();
    for (DWORD code : {0UL, 1UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL, 8UL, 259UL, 0xc0000005UL}) {
        const auto args = L"exit-with " + std::to_wstring(code);
        const auto result = launch_and_wait(self, args.c_str(), L"open");
        check(result.code == code && result.error == ERROR_SUCCESS, "lost a one-shot child exit status");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "idle") {
            Sleep(INFINITE);
            return 0;
        }
        if (argc == 3 && std::string(argv[1]) == "exit-with") ExitProcess(std::stoul(argv[2]));
        if (argc == 5) {
            return run_peer(argv[1], wide_arg(argv[2]), std::stoul(argv[3]),
                            static_cast<DWORD_PTR>(std::stoull(argv[4])));
        }
        check(argc == 1, "unexpected test invocation");
        test_child_status();
        test_concurrent_handoff();
        test_publication_and_scheduled_start();
        test_shutdown_resume();
        test_observe_dwm();

        auto available = read_mask(GetCurrentProcess());
        const auto first = available & -available;
        available &= ~first;
        const auto second = available & -available;
        available &= ~second;
        const auto third = available & -available;
        if (third == 0) {
            std::cout << "Affinity regression requires at least three available CPUs.\n";
            return 77;
        }
        const TestMasks masks{first, second, third};
        test_shutdown_step(masks);
        test_auto_pause(masks);
        test_affinity(masks);
        test_handoff(masks, L"cooperative", MaintenanceAccess::Ready);
        test_handoff(masks, L"legacy", MaintenanceAccess::NoShutdownChannel);
        test_handoff(masks, L"stalled", MaintenanceAccess::Unavailable);
        test_handoff(masks, L"crash", MaintenanceAccess::UncleanShutdown);
        std::cout << "Affinity lifecycle and handoff checks passed.\n";
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
