// Exercise the real engine and handoff helpers without starting the daemon or installer.
#define WCG_AFFINITY_LIFECYCLE_TEST
#include "../src/main.cpp"
#include <functional>
#include <stdexcept>

namespace {

constexpr DWORD waitMs = 5000;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

class Child {
public:
    explicit Child(const std::wstring& args, wchar_t* desktop = nullptr)
        : process_(nullptr, CloseHandle), thread_(nullptr, CloseHandle) {
        const auto image = get_self_exe_path();
        std::wstring command = L"\"" + image + L"\" " + args;
        STARTUPINFOW startup{sizeof(startup)};
        startup.lpDesktop = desktop;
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

    DwmCpu cpu{};
    CompositorStats stats{.dwmHz = 10.0, .dwmTargetHz = 60.0, .valid = true};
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
    {
        // Healthy VRR/G-Sync (reduced Hz, low DWM CPU) must never trigger degraded auto-heal.
        AutoHealTest test;
        test.cfg.dwmDegradedSeconds = 0.01;
        test.stats = {.dwmHz = 149.0, .dwmTargetHz = 240.0, .valid = true};
        test.cpu.hotThreadPct = 7.0;
        test.cpu.totalCpuPct = 7.0;
        test.observe();
        test.observe();
        test.observe();
        test.expect_no_recovery("low-CPU VRR cadence triggered degraded auto-heal");
    }
    {
        // Sustained degraded DWM spin/leak (e.g. 149/240 Hz + 40% hot thread / 52% total CPU) must auto-heal.
        AutoHealTest test;
        test.cfg.dwmDegradedSeconds = 0.01;
        test.stats = {.dwmHz = 149.0, .dwmTargetHz = 240.0, .valid = true};
        test.cpu.hotThreadPct = 40.0;
        test.cpu.totalCpuPct = 52.0;
        test.observe();
        test.expect_no_recovery("one degraded observation triggered auto-heal");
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

void end_child(const Child& child) {
    check(TerminateProcess(child.handle(), 0) &&
          WaitForSingleObject(child.handle(), waitMs) == WAIT_OBJECT_0, "end a disposable child");
}

// A sample that looks as if `parent` had started `child`. Windows hands a new process its
// parent's affinity mask and, for an Idle parent, its priority class; the tests set those on
// the child directly because every disposable child is really started by the test itself.
ProcSample child_of(const Child& child, const Child& parent) {
    auto sample = sample_for(child.pid);
    sample.parentPid = parent.pid;
    return sample;
}

void test_inherited_affinity(const TestMasks& masks) {
    auto cfg = test_config();
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create inherited-affinity shutdown event");
    StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());

    Child launcher(L"idle");
    set_mask(launcher, masks.baseline());
    const Samples before{{launcher.pid, sample_for(launcher.pid)}};
    engine.step(before, before, 1.0);
    check(read_mask(launcher.handle()) == masks.oneWorkloadCpu, "launcher was not confined");

    Child game(L"idle");      // started by the confined launcher
    Child shell(L"idle");     // a protected process started by the confined launcher
    Child unrelated(L"idle"); // happens to carry the same mask, but the guard never set it
    for (const Child* child : {&game, &shell, &unrelated}) set_mask(*child, masks.oneWorkloadCpu);

    Samples after = before;
    after.emplace(game.pid, child_of(game, launcher));
    auto shellSample = child_of(shell, launcher);
    shellSample.lowerName = L"explorer.exe";
    after.emplace(shell.pid, std::move(shellSample));
    after.emplace(unrelated.pid, sample_for(unrelated.pid));
    engine.step(before, after, 1.0);
    check(engine.total_affinity_isolated() == 2, "an inherited workload mask was not taken into ownership");
    check(read_mask(game.handle()) == masks.oneWorkloadCpu, "adopting an inherited mask changed it");
    check(read_mask(shell.handle()) == masks.baseline(), "a protected process kept an inherited workload mask");

    check(engine.set_paused(true), "pause with an inherited mask");
    check(read_mask(launcher.handle()) == masks.baseline(), "pause did not restore the launcher");
    check(read_mask(game.handle()) == masks.baseline(), "pause left the launcher's child confined");
    check(read_mask(unrelated.handle()) == masks.oneWorkloadCpu, "pause changed a mask the guard never set");

    // A launcher that exits right after starting the real program: the child is first seen
    // one tick after its parent is gone.
    check(engine.set_paused(false), "resume before the launcher exits");
    engine.step(after, after, 1.0);
    check(read_mask(launcher.handle()) == masks.oneWorkloadCpu, "launcher was not confined again after resume");
    end_child(launcher);
    Samples withoutLauncher = after;
    withoutLauncher.erase(launcher.pid);
    engine.step(after, withoutLauncher, 1.0);

    Child late(L"idle");
    set_mask(late, masks.oneWorkloadCpu);
    Samples withLate = withoutLauncher;
    withLate.emplace(late.pid, child_of(late, launcher));
    engine.step(withoutLauncher, withLate, 1.0);
    check(engine.set_paused(true), "pause after the launcher exited");
    check(read_mask(late.handle()) == masks.baseline(),
          "a child first seen after its launcher exited stayed confined");
}

// A process that will not take its cores back must never leave the guard stuck: Pause has to
// stay reversible, and a mask the guard only inherited is not worth blocking Pause or Exit for.
void test_refused_affinity_restore(const TestMasks& masks) {
    auto cfg = test_config();
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create refused-restore shutdown event");
    StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());

    Child launcher(L"idle");
    set_mask(launcher, masks.baseline());
    const Samples before{{launcher.pid, sample_for(launcher.pid)}};
    engine.step(before, before, 1.0);
    check(read_mask(launcher.handle()) == masks.oneWorkloadCpu, "launcher was not confined");

    Child helper(L"idle"); // started by the confined launcher, e.g. a sandboxed web helper
    set_mask(helper, masks.oneWorkloadCpu);
    Samples after = before;
    after.emplace(helper.pid, child_of(helper, launcher));
    engine.step(before, after, 1.0);
    check(engine.total_affinity_isolated() == 2, "the inherited mask was not taken into ownership");

    // Only the inherited mask is refused: Pause completes and lets go of it.
    engine.refuse_affinity_restore_for_test(helper.pid, true);
    check(engine.set_paused(true), "an inherited mask that could not be widened blocked Pause");
    check(read_mask(launcher.handle()) == masks.baseline(), "pause did not restore the launcher");
    check(engine.total_affinity_isolated() == 0, "pause kept ownership of a mask it could not restore");
    check(engine.set_paused(false) && !cfg.paused.load(), "resume failed after an inherited mask was let go");
    engine.step(after, after, 1.0);
    check(read_mask(launcher.handle()) == masks.oneWorkloadCpu, "launcher was not confined again after resume");

    // A mask the guard set itself is refused: Pause reports it and stays paused, as before...
    engine.refuse_affinity_restore_for_test(launcher.pid, true);
    check(!engine.set_paused(true), "pause claimed success while a process was still confined");
    check(cfg.paused.load(), "a failed restore did not leave enforcement paused");
    check(read_mask(launcher.handle()) == masks.oneWorkloadCpu, "the refused process changed anyway");
    // ...but the user can always switch the guard back on,
    check(engine.set_paused(false) && !cfg.paused.load(), "a failed restore left the guard stuck paused");
    // and a later pause completes by itself once the process cooperates.
    check(!engine.set_paused(true), "second pause claimed success while a process was still confined");
    engine.refuse_affinity_restore_for_test(launcher.pid, false);
    engine.step(after, after, 1.0);
    check(read_mask(launcher.handle()) == masks.baseline(), "a paused guard did not retry the restore");
    check(engine.total_affinity_isolated() == 0, "the retried restore kept ownership");
    check(cfg.paused.load(), "retrying a restore resumed enforcement by itself");
}

// Tray Exit (or a setup handoff) while one process will not take its cores back: the daemon
// cannot exit, but it must stay usable instead of ending up switched off with no way back.
void test_failed_shutdown(const TestMasks& masks) {
    auto cfg = test_config();
    UniqueHandle request(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!request, "create shutdown request event");
    StabilityEngine engine(cfg, masks.topology(), true, request.get());

    Child workload(L"idle");
    set_mask(workload, masks.baseline());
    const Samples samples{{workload.pid, sample_for(workload.pid)}};
    engine.step(samples, samples, 1.0);
    check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "workload was not confined");

    engine.refuse_affinity_restore_for_test(workload.pid, true);
    check(SetEvent(request.get()), "request shutdown");
    check(!attempt_shutdown(engine, request.get(), 0), "shutdown completed while a process was still confined");
    check(cfg.paused.load(), "a failed shutdown did not leave enforcement paused");
    check(engine.set_paused(false) && !cfg.paused.load(), "a failed Exit left the guard stuck paused");
    engine.step(samples, samples, 1.0);
    check(engine.total_affinity_isolated() == 1, "the guard did not work again after a failed Exit");

    // The refusal goes away a moment later (the process was only busy exiting): the same
    // attempt waits for it and completes.
    check(SetEvent(request.get()), "request shutdown again");
    std::thread cooperate([&] {
        Sleep(300);
        engine.refuse_affinity_restore_for_test(workload.pid, false);
    });
    const bool completed = attempt_shutdown(engine, request.get(), 3000);
    cooperate.join();
    g_stop.store(false); // shared with the tests that follow
    check(completed, "shutdown gave up on a process that only needed a moment");
    check(read_mask(workload.handle()) == masks.baseline(), "shutdown left the workload confined");
}

void test_compiler_throttle() {
    auto cfg = test_config();
    cfg.throttleCompilers = true;
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create compiler-throttle shutdown event");
    StabilityEngine engine(cfg, CpuTopology{}, true, shutdown.get());

    Child buildTool(L"idle");
    // The test may itself run below Normal (some CI runners do); children then start there too.
    const DWORD baseline = GetPriorityClass(buildTool.handle());
    if (baseline == IDLE_PRIORITY_CLASS) {
        std::cerr << "Skipping the compiler throttle check: the test itself runs at Idle.\n";
        return;
    }
    const DWORD inherited = baseline == BELOW_NORMAL_PRIORITY_CLASS ? baseline : NORMAL_PRIORITY_CLASS;
    const auto expect_class = [](const Child& child, DWORD expected, const char* message) {
        const DWORD actual = GetPriorityClass(child.handle());
        if (actual != expected) {
            std::cerr << "priority class 0x" << std::hex << actual << ", expected 0x" << expected << std::dec << '\n';
        }
        check(actual == expected, message);
    };
    auto toolSample = sample_for(buildTool.pid);
    toolSample.lowerName = L"cargo.exe";
    const Samples before{{buildTool.pid, std::move(toolSample)}};
    engine.step(before, before, 1.0);
    check(GetPriorityClass(buildTool.handle()) == IDLE_PRIORITY_CLASS, "build tool was not throttled");

    // `cargo run`: the program inherits Idle from the throttled build tool.
    Child program(L"idle");
    check(SetPriorityClass(program.handle(), IDLE_PRIORITY_CLASS), "model an inherited Idle priority class");
    auto programSample = child_of(program, buildTool);
    programSample.lowerName = L"game.exe";
    Samples after = before;
    after.emplace(program.pid, std::move(programSample));
    engine.step(before, after, 1.0);
    expect_class(program, inherited, "a program started by a throttled build tool stayed at Idle");
    check(GetPriorityClass(buildTool.handle()) == IDLE_PRIORITY_CLASS, "the build tool itself lost its throttle");

    check(engine.set_paused(true), "pause with a throttled build tool");
    expect_class(buildTool, baseline, "pause did not give the build tool its priority class back");
}

void test_runaway_thread() {
    auto cfg = test_config();
    cfg.neutralizeRunawayPrio15 = true;
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create runaway-thread shutdown event");
    StabilityEngine engine(cfg, CpuTopology{}, true, shutdown.get());

    Child worker(L"idle");
    const HANDLE thread = worker.primary_thread();
    const uint32_t tid = GetThreadId(thread);
    FILETIME created{}, exited{}, kernel{}, user{};
    check(tid && GetThreadTimes(thread, &created, &exited, &kernel, &user), "read the stand-in thread identity");
    check(SetThreadPriority(thread, THREAD_PRIORITY_TIME_CRITICAL), "make the stand-in thread time-critical");

    // The stand-in sleeps. Describe it to the engine as one thread that burns a full core.
    Samples samples{{worker.pid, sample_for(worker.pid)}};
    auto& threads = samples.at(worker.pid).threads;
    threads.clear();
    ThreadSample hot{};
    hot.tid = tid;
    hot.creationTime = filetime_ticks(created);
    hot.priority = 15;
    hot.basePriority = 15;
    threads.emplace(tid, hot);
    const auto tick = [&] {
        const Samples previous = samples;
        samples.at(worker.pid).threads.at(tid).totalTime100ns += 10000000; // one second of CPU
        engine.step(previous, samples, 1.0);
    };

    tick();
    check(GetThreadPriority(thread) == THREAD_PRIORITY_TIME_CRITICAL, "a single hot tick demoted the thread");
    tick();
    check(GetThreadPriority(thread) == THREAD_PRIORITY_BELOW_NORMAL && engine.total_neutralized() == 1,
          "a sustained time-critical spinner was not demoted");
    tick();
    tick();
    tick();
    check(engine.total_neutralized() == 1, "an already demoted thread was demoted again");

    check(engine.set_paused(true), "pause with a demoted thread");
    check(GetThreadPriority(thread) == THREAD_PRIORITY_TIME_CRITICAL,
          "pause did not give the thread its priority back");

    // Priority 16 and above (realtime class, MMCSS audio/video) is left alone unless asked for.
    check(engine.set_paused(false), "resume before the realtime check");
    samples.at(worker.pid).threads.at(tid).priority = 24;
    tick();
    tick();
    tick();
    check(GetThreadPriority(thread) == THREAD_PRIORITY_TIME_CRITICAL && engine.total_neutralized() == 1,
          "a priority 24 thread was demoted without runaway_include_realtime");
    cfg.runawayIncludeRealtime = true;
    tick();
    tick();
    check(GetThreadPriority(thread) == THREAD_PRIORITY_BELOW_NORMAL && engine.total_neutralized() == 2,
          "runaway_include_realtime did not extend the range");
    check(engine.set_paused(true), "pause after the realtime check");
}

void write_journal(const std::wstring& path, const std::string& records) {
    std::ofstream out{std::filesystem::path(path), std::ios::binary | std::ios::trunc};
    out << JOURNAL_HEADER << "\n" << records;
    check(static_cast<bool>(out), "write a journal by hand");
}

bool file_exists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

void test_crash_journal(const TestMasks& masks) {
    wchar_t tempDir[MAX_PATH]{};
    check(GetTempPathW(MAX_PATH, tempDir) != 0, "locate the temporary directory");
    const std::wstring path = std::wstring(tempDir) + L"wcg-journal-test-" +
        std::to_wstring(GetCurrentProcessId()) + L".journal";
    DeleteFileW(path.c_str());

    Child workload(L"idle");
    set_mask(workload, masks.baseline());
    const auto sample = sample_for(workload.pid);
    const Samples samples{{workload.pid, sample}};
    {
        auto cfg = test_config();
        UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
        check(!!shutdown, "create journal shutdown event");
        StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
        engine.set_journal_path(path);
        check(file_exists(path), "a running daemon must always keep a journal");
        engine.step(samples, samples, 1.0);
        check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "journal test workload was not confined");
        // The engine goes away without restoring anything, as if the daemon had been killed.
    }
    check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "the killed daemon's mask is still in place");
    auto recovered = recover_owned_state(path);
    check(recovered && *recovered == 1, "the journal did not account for the confined workload");
    check(read_mask(workload.handle()) == masks.baseline(), "recovery did not restore the original mask");
    check(!file_exists(path), "recovery left the journal behind");
    check(!recover_owned_state(path), "a missing journal was reported as a recovery");

    // A record must never reach a different process that reuses the PID...
    set_mask(workload, masks.oneWorkloadCpu);
    const auto record = [&](uint64_t creationTime, DWORD_PTR applied) {
        return "A " + std::to_string(workload.pid) + " " + std::to_string(creationTime) + " " +
            std::to_string(masks.baseline()) + " " + std::to_string(applied) + "\n";
    };
    write_journal(path, record(sample.creationTime + 1, masks.oneWorkloadCpu));
    recovered = recover_owned_state(path);
    check(recovered && *recovered == 0 && read_mask(workload.handle()) == masks.oneWorkloadCpu,
          "recovery acted on a process with a different creation time");
    // ...or overwrite a mask that something else has changed since.
    write_journal(path, record(sample.creationTime, masks.otherWorkloadCpu));
    recovered = recover_owned_state(path);
    check(recovered && *recovered == 0 && read_mask(workload.handle()) == masks.oneWorkloadCpu,
          "recovery overwrote a mask the daemon no longer owned");

    // A clean shutdown leaves nothing to recover.
    set_mask(workload, masks.baseline());
    {
        auto cfg = test_config();
        UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
        check(!!shutdown, "create clean-exit shutdown event");
        StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
        engine.set_journal_path(path);
        engine.step(samples, samples, 1.0);
        check(engine.set_paused(true), "restore before a clean exit");
        engine.close_journal();
    }
    check(read_mask(workload.handle()) == masks.baseline() && !file_exists(path),
          "a clean exit left a journal behind");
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

// A stand-in for Explorer's taskbar. It lives on a private desktop, so no real tray is touched.
class FakeTaskbar {
public:
    FakeTaskbar() {
        UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
        check(answer_ && ready, "create stand-in taskbar events");
        thread_ = std::thread([&] {
            WNDCLASSW wc{};
            wc.lpfnWndProc = proc;
            wc.hInstance = GetModuleHandleW(nullptr);
            wc.lpszClassName = L"Shell_TrayWnd";
            RegisterClassW(&wc);
            window_ = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 0, 0,
                                      nullptr, nullptr, wc.hInstance, this);
            SetEvent(ready.get());
            MSG msg{};
            while (window_ && GetMessageW(&msg, nullptr, 0, 0) > 0) DispatchMessageW(&msg);
        });
        WaitForSingleObject(ready.get(), INFINITE);
    }

    ~FakeTaskbar() {
        SetEvent(answer_.get());
        if (window_) PostMessageW(window_, WM_CLOSE, 0, 0);
        thread_.join();
    }

    void hang() { ResetEvent(answer_.get()); }
    void recover() { SetEvent(answer_.get()); }
    void expect(const std::function<bool(const FakeTaskbar&)>& condition, const char* message) {
        std::unique_lock<std::mutex> lk(mu_);
        check(changed_.wait_for(lk, std::chrono::milliseconds(waitMs), [&] { return condition(*this); }), message);
    }

    // Read these inside expect().
    bool shown = false;
    int calls = 0;
    int waiting = 0;
    std::wstring tip;
    std::wstring balloon;

private:
    static LRESULT CALLBACK proc(HWND window, UINT msg, WPARAM wParam, LPARAM lParam) {
        if (msg == WM_CREATE) {
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(
                reinterpret_cast<const CREATESTRUCTW*>(lParam)->lpCreateParams));
        }
        if (msg == WM_DESTROY) PostQuitMessage(0);
        if (msg == WM_COPYDATA) {
            return reinterpret_cast<FakeTaskbar*>(GetWindowLongPtrW(window, GWLP_USERDATA))
                ->receive(*reinterpret_cast<const COPYDATASTRUCT*>(lParam));
        }
        return DefWindowProcW(window, msg, wParam, lParam);
    }

    // Shell_NotifyIcon sends a signature, the message and NOTIFYICONDATA with 32-bit handles.
    LRESULT receive(const COPYDATASTRUCT& data) {
        constexpr size_t messageAt = 4, flagsAt = 20, tipAt = 32, infoAt = 296;
        if (data.dwData != 1 || data.cbData < infoAt + sizeof(NOTIFYICONDATAW::szInfo)) return FALSE;
        {
            std::lock_guard<std::mutex> lk(mu_);
            ++waiting;
        }
        changed_.notify_all();
        WaitForSingleObject(answer_.get(), INFINITE);

        const auto* bytes = static_cast<const BYTE*>(data.lpData);
        DWORD message = 0, flags = 0;
        std::memcpy(&message, bytes + messageAt, sizeof(message));
        std::memcpy(&flags, bytes + flagsAt, sizeof(flags));
        std::lock_guard<std::mutex> lk(mu_);
        --waiting;
        ++calls;
        const bool known = shown;
        if (message != NIM_DELETE && known == (message == NIM_MODIFY)) {
            shown = true;
            if (flags & NIF_TIP) tip = reinterpret_cast<const wchar_t*>(bytes + tipAt);
            if (flags & NIF_INFO) balloon = reinterpret_cast<const wchar_t*>(bytes + infoAt);
        }
        if (message == NIM_DELETE) shown = false;
        changed_.notify_all();
        return message == NIM_ADD ? !known : known;
    }

    UniqueHandle answer_{CreateEventW(nullptr, TRUE, TRUE, nullptr), CloseHandle};
    std::mutex mu_;
    std::condition_variable changed_;
    std::thread thread_;
    HWND window_ = nullptr;
};

class FakeTray {
public:
    FakeTray() {
        WNDCLASSW wc{};
        wc.lpfnWndProc = tray_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"WcgTestTray";
        RegisterClassW(&wc);
        window = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"", WS_POPUP, 0, 0, 0, 0,
                                 nullptr, nullptr, wc.hInstance, nullptr);
        check(window != nullptr, "create a tray window");
        ctx.cfg = &cfg;
        ctx.compMon = &monitor;
        ctx.engine = &engine;
        ctx.hwnd = window;
        for (HICON* icon : {&ctx.iconGreen, &ctx.iconYellow, &ctx.iconRed, &ctx.iconGray}) {
            *icon = create_status_icon(RGB(46, 204, 113));
        }
        ctx.nid.cbSize = sizeof(ctx.nid);
        ctx.nid.hWnd = window;
        ctx.nid.uID = ID_TRAY_ICON;
        ctx.nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        ctx.nid.uCallbackMessage = WM_TRAYICON;
        g_tray = &ctx;
    }

    ~FakeTray() {
        if (g_tray) close_tray(ctx, 0);
    }

    void refresh(bool paused) {
        cfg.paused.store(paused);
        SendMessageW(window, WM_TIMER, 1, 0);
    }

    GuardConfig cfg = test_config();
    StabilityEngine engine{cfg, CpuTopology{}, false, nullptr};
    CompositorMonitor monitor;
    TrayContext ctx;
    HWND window = nullptr;
};

bool shows_paused(const FakeTaskbar& bar) { return bar.shown && bar.tip.find(L"PAUSED") != std::wstring::npos; }
bool shows_running(const FakeTaskbar& bar) { return bar.shown && bar.tip.find(L"PAUSED") == std::wstring::npos; }

// Runs in a child process on a private desktop.
void test_tray_notifications() {
    check(FindWindowW(L"Shell_TrayWnd", nullptr) == nullptr, "the private desktop has a real taskbar");
    g_wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    {
        // The taskbar appears after the guard, and is later replaced by a new one.
        FakeTray tray;
        tray.refresh(false);
        Sleep(100);
        {
            FakeTaskbar bar;
            bar.expect(shows_running, "the icon was not added to a taskbar that appeared later");
            NOTIFYICONDATAW notice = tray.ctx.nid;
            notice.uFlags = NIF_INFO;
            wcscpy_s(notice.szInfo, L"notice");
            tray.ctx.notifier.balloon(notice);
            bar.expect([](const FakeTaskbar& b) { return b.balloon == L"notice"; }, "the balloon was not shown");
        }
        FakeTaskbar restarted;
        SendMessageW(tray.window, g_wmTaskbarCreated, 0, 0);
        restarted.expect(shows_running, "the icon did not return after an Explorer restart");
        const HWND window = tray.window;
        close_tray(tray.ctx, waitMs);
        restarted.expect([](const FakeTaskbar& b) { return !b.shown; }, "a normal exit left the icon behind");
        check(!IsWindow(window), "a normal exit left the tray window behind");
    }
    {
        // Every wait below ends only because the tray thread itself lets the taskbar go on, so a
        // blocking call would stop this test until its time limit.
        FakeTaskbar bar;
        FakeTray tray;
        tray.refresh(false);
        bar.expect(shows_running, "the icon was not added");
        bar.hang();
        tray.refresh(true);
        bar.expect([](const FakeTaskbar& b) { return b.waiting == 1; }, "the taskbar got no update to hang on");
        int before = 0;
        bar.expect([&](const FakeTaskbar& b) { before = b.calls; return true; }, "read the call count");
        for (int i = 0; i < 1000; ++i) tray.refresh(i % 2 != 0);
        bar.recover();
        bar.expect([&](const FakeTaskbar& b) { return b.calls >= before + 2 && shows_paused(b); },
                   "the newest state was not shown after a hang");
        Sleep(100);
        bar.expect([&](const FakeTaskbar& b) { return b.calls == before + 2; }, "old states were sent after a hang");

        bar.hang();
        tray.refresh(false);
        bar.expect([](const FakeTaskbar& b) { return b.waiting == 1; }, "the taskbar got no second update");
        close_tray(tray.ctx, 50);
        ICONINFO icon{};
        check(IsWindow(tray.window) && GetIconInfo(tray.ctx.iconGreen, &icon),
              "exit freed the window or an icon that a stuck call may still use");
        DeleteObject(icon.hbmColor);
        DeleteObject(icon.hbmMask);
        SendMessageW(tray.window, WM_TRAYICON, 0, WM_RBUTTONUP); // must be ignored once the tray is closed
        bar.recover();
        bar.expect([](const FakeTaskbar& b) { return !b.shown; }, "the icon was not removed after a late answer");
        DestroyWindow(tray.window);
    }
    // Last: leave a call that is never answered. The child process must still end by itself.
    auto* stuck = new FakeTaskbar;
    FakeTray tray;
    stuck->hang();
    tray.refresh(false);
    stuck->expect([](const FakeTaskbar& b) { return b.waiting == 1; }, "the taskbar got no last update");
    close_tray(tray.ctx, 50);
}

void test_tray_on_private_desktop() {
    std::wstring name = L"WcgTrayTest" + std::to_wstring(GetCurrentProcessId());
    const HDESK desktop = CreateDesktopW(name.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    check(desktop != nullptr, "create a private desktop");
    const Child child(L"tray", name.data());
    DWORD code = 1;
    const bool ended = WaitForSingleObject(child.handle(), 4 * waitMs) == WAIT_OBJECT_0 &&
                       GetExitCodeProcess(child.handle(), &code);
    CloseDesktop(desktop);
    check(ended, "a tray update waited for a hung taskbar");
    check(code == 0, "tray notification checks failed");
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "idle") {
            Sleep(INFINITE);
            return 0;
        }
        if (argc == 2 && std::string(argv[1]) == "tray") {
            test_tray_notifications();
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
        test_compiler_throttle();
        test_runaway_thread();
        test_tray_on_private_desktop();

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
        test_affinity(masks);
        test_inherited_affinity(masks);
        test_refused_affinity_restore(masks);
        test_failed_shutdown(masks);
        test_crash_journal(masks);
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
