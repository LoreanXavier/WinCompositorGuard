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

// 1 = EcoQoS on, 0 = left to Windows, -1 = cannot be read here.
int eco_qos(const Child& child) {
    using GetInfo = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
    const auto getInfo = reinterpret_cast<GetInfo>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessInformation")));
    WCG_PROCESS_POWER_THROTTLING_STATE state{};
    state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    if (!getInfo || !getInfo(child.handle(), ProcessPowerThrottling, &state, sizeof(state))) return -1;
    return (state.ControlMask & state.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) ? 1 : 0;
}

// The child under a compiler's name, with every thread either waiting for a CPU or blocked.
ProcSample compiler_sample(const Child& child, bool ready, const wchar_t* name = L"cl.exe") {
    auto sample = sample_for(child.pid);
    sample.lowerName = name;
    for (auto& [tid, thread] : sample.threads) thread.ready = ready;
    return sample;
}

std::string read_file(const std::wstring& path) {
    std::ifstream in{std::filesystem::path(path), std::ios::binary};
    return {std::istreambuf_iterator<char>(in), {}};
}

void test_starvation_relief() {
    Child compiler(L"idle");
    const DWORD baseline = GetPriorityClass(compiler.handle());
    if (baseline != NORMAL_PRIORITY_CLASS && baseline != BELOW_NORMAL_PRIORITY_CLASS) {
        std::cerr << "Skipping the starvation relief check: the test itself runs at an unusual priority.\n";
        return;
    }
    wchar_t tempDir[MAX_PATH]{};
    check(GetTempPathW(MAX_PATH, tempDir) != 0, "locate the temporary directory");
    const std::wstring path = std::wstring(tempDir) + L"wcg-relief-test-" +
        std::to_wstring(GetCurrentProcessId()) + L".journal";

    auto cfg = test_config();
    cfg.throttleCompilers = true;
    cfg.isolateInteractiveCore = false;
    CpuTopology topo;
    topo.fullMask = 3; // two CPUs: one compiler may be lifted at a time
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create starvation-relief shutdown event");
    const auto class_of = [](const Child& child) { return GetPriorityClass(child.handle()); };
    const auto tick = [&](StabilityEngine& engine, bool ready, double coresUsed = 0.0) {
        Samples before{{compiler.pid, compiler_sample(compiler, ready)}};
        Samples after = before;
        after.at(compiler.pid).totalTime100ns += static_cast<int64_t>(coresUsed * 1e7);
        engine.step(before, after, 1.0);
    };
    {
        StabilityEngine engine(cfg, topo, true, shutdown.get());
        engine.set_journal_path(path);
        tick(engine, false);
        check(class_of(compiler) == IDLE_PRIORITY_CLASS, "compiler was not throttled");
        const int throttledEco = eco_qos(compiler);
        tick(engine, false);
        check(class_of(compiler) == IDLE_PRIORITY_CLASS, "a compiler that waits for I/O was lifted");
        tick(engine, true, 0.5);
        check(class_of(compiler) == IDLE_PRIORITY_CLASS, "a compiler that makes progress was lifted");

        const std::string journal = read_file(path);
        check(DeleteFileW(path.c_str()), "remove the journal to detect a rewrite");
        tick(engine, true);
        check(class_of(compiler) == baseline, "a starved compiler was not lifted");
        check(eco_qos(compiler) <= 0, "a lifted compiler kept EcoQoS");
        tick(engine, true, 0.9);
        check(class_of(compiler) == baseline, "a lifted compiler was throttled at once");
        int lowered = 0;
        for (int i = 0; i < 10 && class_of(compiler) == baseline; ++i, ++lowered) tick(engine, true, 0.9);
        check(lowered > 0 && lowered < 10 && class_of(compiler) == IDLE_PRIORITY_CLASS,
              "a lifted compiler never went back to Idle");
        check(eco_qos(compiler) == throttledEco, "EcoQoS did not come back after the lift");
        check(!file_exists(path), "a lift rewrote the crash journal");

        // Pause, Exit and Reload Config all go through this restore.
        tick(engine, true);
        check(class_of(compiler) == baseline, "a compiler that starved again was not lifted again");
        check(engine.set_paused(true), "pause with a lifted compiler");
        check(class_of(compiler) == baseline && eco_qos(compiler) <= 0, "pause lost the original state of a lifted compiler");
        tick(engine, true);
        check(class_of(compiler) == baseline, "a paused guard changed a compiler");
        check(engine.set_paused(false), "resume after a pause with a lifted compiler");

        // A guard killed during a lift: the record written when it throttled is enough.
        write_journal(path, journal.substr(journal.find('\n') + 1));
        check(recover_owned_state(path).has_value() && class_of(compiler) == baseline,
              "recovery changed a compiler that was back at its original class");
    }

    // One that started above Normal is lifted to Normal only, and still gets its own class back.
    check(SetPriorityClass(compiler.handle(), ABOVE_NORMAL_PRIORITY_CLASS), "raise the disposable compiler");
    for (const bool crash : {false, true}) {
        cfg.paused.store(false);
        StabilityEngine engine(cfg, topo, true, shutdown.get());
        engine.set_journal_path(path);
        tick(engine, false);
        tick(engine, true);
        check(class_of(compiler) == NORMAL_PRIORITY_CLASS, "a high-priority compiler was not lifted to Normal");
        if (crash) check(recover_owned_state(path) == 1, "recovery skipped a lifted compiler");
        else check(engine.set_paused(true), "pause with a lifted high-priority compiler");
        check(class_of(compiler) == ABOVE_NORMAL_PRIORITY_CLASS, "a lifted compiler lost its original class");
    }

    // ninja -> cmd -> cl: the compiler starts at Idle, so the guard never throttles it itself.
    // The unowned one was put at Idle by somebody else and is none of our business.
    Child ninja(L"idle"), shell(L"idle"), nested(L"idle"), sibling(L"idle"), unowned(L"idle");
    StabilityEngine engine(cfg, topo, true, shutdown.get());
    Samples before{{ninja.pid, compiler_sample(ninja, false, L"ninja.exe")}};
    engine.step(before, before, 1.0);
    check(class_of(ninja) == IDLE_PRIORITY_CLASS, "ninja was not throttled");
    for (const Child* child : {&shell, &nested, &sibling, &unowned}) {
        check(SetPriorityClass(child->handle(), IDLE_PRIORITY_CLASS), "model an inherited Idle class");
    }
    const auto snapshot = [&] {
        Samples samples{{ninja.pid, compiler_sample(ninja, false, L"ninja.exe")},
                        {shell.pid, compiler_sample(shell, false, L"cmd.exe")}};
        samples.at(shell.pid).parentPid = ninja.pid;
        for (const Child* child : {&nested, &sibling, &unowned}) {
            samples.emplace(child->pid, compiler_sample(*child, true));
        }
        samples.at(nested.pid).parentPid = shell.pid;
        samples.at(sibling.pid).parentPid = ninja.pid;
        return samples;
    };
    engine.step(before, snapshot(), 1.0);
    check(class_of(shell) == lifted_compiler_class(baseline), "a shell started by ninja stayed at Idle");
    check(class_of(nested) == IDLE_PRIORITY_CLASS && class_of(sibling) == IDLE_PRIORITY_CLASS,
          "a compiler lost the throttle it inherited");
    auto now = snapshot();
    engine.step(now, now, 1.0);
    check((class_of(nested) == baseline) != (class_of(sibling) == baseline),
          "not exactly one of two starved compilers was lifted on two CPUs");
    check(class_of(unowned) == IDLE_PRIORITY_CLASS, "relief touched a compiler the guard never throttled");

    // The PID of a throttled compiler now belongs to another process.
    engine.set_paused(true);
    check(class_of(nested) == baseline && class_of(sibling) == baseline, "pause left an inherited Idle class behind");
    check(class_of(unowned) == IDLE_PRIORITY_CLASS, "pause changed a class the guard never set");
    engine.set_paused(false);
    before = {{sibling.pid, compiler_sample(sibling, false)}};
    engine.step(before, before, 1.0);
    before = {{sibling.pid, compiler_sample(sibling, true)}};
    before.at(sibling.pid).creationTime += 1;
    engine.step(before, before, 1.0);
    check(class_of(sibling) == IDLE_PRIORITY_CLASS, "relief acted on a reused PID");
    DeleteFileW(path.c_str());
}

// The production scanner, limited to disposable children that go under another name. Only these
// ever reach the engine, so the real worker loop can run here.
struct ChildScanner {
    NtScanner scanner;
    std::mutex mu;
    std::unordered_map<uint32_t, std::wstring> names;
    std::atomic<int> scans{0}, checks{0}, failedChecks{0};

    void add(const Child& child, const wchar_t* name) {
        std::lock_guard<std::mutex> lk(mu);
        names[child.pid] = name;
    }
    bool keep(ProcSample& sample) {
        std::lock_guard<std::mutex> lk(mu);
        const auto it = names.find(sample.pid);
        if (it == names.end()) return false;
        sample.lowerName = it->second;
        return true;
    }
    ProcessSamples snapshot() {
        auto all = scanner.snapshot();
        std::erase_if(all, [&](auto& entry) { return !keep(entry.second); });
        ++scans;
        return all;
    }
    bool new_processes(std::vector<ProcSample>& started) {
        const bool worked = scanner.new_processes(started);
        std::erase_if(started, [&](auto& sample) { return !keep(sample); });
        ++checks;
        if (!worked) ++failedChecks;
        return worked;
    }
};

LONG WINAPI query_without_names(ULONG kind, PVOID data, ULONG size, PULONG needed) {
    static const auto real = reinterpret_cast<PFN_NtQuerySystemInformation>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation")));
    return kind == 252 ? static_cast<LONG>(0xC0000003U) : real(kind, data, size, needed);
}

// Reports success, but the data is not a process list.
template <int Kind>
LONG WINAPI query_with_bad_names(ULONG kind, PVOID data, ULONG size, PULONG needed) {
    if (kind != 252) return query_without_names(kind, data, size, needed);
    *needed = Kind == 3 ? size + 4096 : 4096;
    std::memset(data, Kind == 0 ? 0xff : 0, 4096);
    auto* entry = static_cast<WCG_SYSTEM_BASIC_PROCESS_INFORMATION*>(data);
    if (Kind >= 2) { // this process under another name, or with a name outside of the answer
        entry->UniqueProcessId = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(GetCurrentProcessId()));
        entry->SequenceNumber = 7;
        entry->ImageName.Length = 8;
        entry->ImageName.Buffer = reinterpret_cast<PWSTR>(static_cast<uint8_t*>(data) + (Kind == 2 ? 48 : 1 << 24));
    }
    return 0;
}

bool class_becomes(const Child& child, DWORD expected, DWORD budgetMs) {
    for (const ULONGLONG end = GetTickCount64() + budgetMs; GetTickCount64() < end; Sleep(5)) {
        if (GetPriorityClass(child.handle()) == expected) return true;
    }
    return GetPriorityClass(child.handle()) == expected;
}

void test_new_process_list() {
    std::vector<ProcSample> started;
    NtScanner real;
    if (real.new_processes(started)) {
        check(started.empty(), "the first names-only query reported old processes as new");
        Child first(L"idle"), second(L"idle");
        check(real.new_processes(started), "a second names-only query failed");
        std::vector<ProcSample> mine;
        for (const auto& s : started) if (s.pid == first.pid || s.pid == second.pid) mine.push_back(s);
        check(mine.size() == 2 && mine[0].pid == first.pid, "new processes are missing or out of order");
        const auto full = sample_for(first.pid);
        check(mine[0].creationTime == full.creationTime && mine[0].parentPid == full.parentPid &&
              mine[0].lowerName == full.lowerName, "the names-only query disagrees with the full scan");
        check(real.new_processes(started) &&
              std::none_of(started.begin(), started.end(), [&](const auto& s) { return s.pid == first.pid; }),
              "a process was reported as new twice");
    } else {
        std::cerr << "This Windows has no names-only process query; only the fallback is tested.\n";
    }
    for (const auto query : {&query_without_names, &query_with_bad_names<0>, &query_with_bad_names<1>,
                             &query_with_bad_names<2>, &query_with_bad_names<3>, &query_with_bad_names<4>}) {
        NtScanner broken;
        broken.set_query_for_test(query);
        for (int i = 0; i < 2; ++i) {
            Child child(L"idle");
            check(!broken.new_processes(started) && started.empty(), "a broken names-only answer was trusted");
        }
    }
}

// Identity rules act on first sight; rules that compare two scans still wait for the second.
void test_first_sight(const TestMasks& masks) {
    auto cfg = test_config();
    cfg.throttleCompilers = true;
    cfg.neutralizeRunawayPrio15 = true;
    cfg.runawayTicksBeforeDemote = 1;
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create first-sight shutdown event");
    StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
    Child compiler(L"idle"), heavy(L"idle");
    const DWORD baseline = GetPriorityClass(compiler.handle());
    if (baseline == IDLE_PRIORITY_CLASS) return;
    set_mask(compiler, masks.baseline());
    set_mask(heavy, masks.baseline());
    check(SetThreadPriority(heavy.primary_thread(), THREAD_PRIORITY_TIME_CRITICAL), "raise the disposable thread");
    Samples first{{compiler.pid, compiler_sample(compiler, false)}, {heavy.pid, sample_for(heavy.pid)}};
    for (auto& [tid, thread] : first.at(heavy.pid).threads) thread.priority = 15;
    first.at(heavy.pid).totalTime100ns = 1'000'000'000;
    const auto summary = engine.step({}, first, 1.0);
    check(GetPriorityClass(compiler.handle()) == IDLE_PRIORITY_CLASS &&
          read_mask(compiler.handle()) == masks.oneWorkloadCpu, "a compiler in the first scan was not governed");
    check(read_mask(heavy.handle()) == masks.baseline() && summary.hotRunaways.empty() &&
          GetThreadPriority(heavy.primary_thread()) == THREAD_PRIORITY_TIME_CRITICAL,
          "a rule that compares two scans acted on the first one");
    engine.step(first, first, 1.0);
    check(read_mask(heavy.handle()) == masks.oneWorkloadCpu, "a heavy process was not confined by the second scan");
    check(engine.set_paused(true), "pause after first-sight rules");
    check(GetPriorityClass(compiler.handle()) == baseline && read_mask(compiler.handle()) == masks.baseline(),
          "pause did not undo first-sight rules");
}

void test_govern_new(const TestMasks& masks) {
    Child tool(L"idle"), shell(L"idle"), nested(L"idle"), compiler(L"idle"), other(L"idle");
    const DWORD baseline = GetPriorityClass(compiler.handle());
    if (baseline == IDLE_PRIORITY_CLASS) return;
    const auto class_of = [](const Child& child) { return GetPriorityClass(child.handle()); };
    wchar_t tempDir[MAX_PATH]{};
    check(GetTempPathW(MAX_PATH, tempDir) != 0, "locate the temporary directory");
    const std::wstring path = std::wstring(tempDir) + L"wcg-new-test-" +
        std::to_wstring(GetCurrentProcessId()) + L".journal";
    auto cfg = test_config();
    cfg.throttleCompilers = true;
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create new-process shutdown event");
    set_mask(compiler, masks.baseline());
    const std::vector<ProcSample> started{compiler_sample(compiler, false)};
    const auto untouched = [&] { return class_of(compiler) == baseline && read_mask(compiler.handle()) == masks.baseline(); };
    {
        StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
        engine.set_journal_path(path);

        cfg.monitorOnly = true;
        engine.govern_new(started, {});
        check(untouched(), "monitor-only mode changed a new process");
        cfg.monitorOnly = false;
        cfg.excludedProcs.insert(L"cl.exe");
        engine.govern_new(started, {});
        check(untouched(), "an excluded new process was changed");
        cfg.excludedProcs.clear();
        check(engine.set_paused(true), "pause before a new process");
        engine.govern_new(started, {});
        check(untouched(), "a paused guard changed a new process");
        check(engine.set_paused(false), "resume before a new process");
        SetEvent(shutdown.get());
        engine.govern_new(started, {});
        check(untouched(), "a guard that is stopping changed a new process");
        ResetEvent(shutdown.get());
        auto reused = started;
        reused[0].creationTime += 1;
        engine.govern_new(reused, {});
        check(untouched(), "a reused PID was changed");
        cfg.throttleCompilers = false;
        engine.govern_new(started, {});
        check(class_of(compiler) == baseline, "throttle_compilers = 0 was ignored for a new process");
        cfg.throttleCompilers = true;
        check(engine.set_paused(true) && engine.set_paused(false), "release the new process again");

        const std::string empty = read_file(path);
        engine.govern_new(started, {});
        check(class_of(compiler) == IDLE_PRIORITY_CLASS && read_mask(compiler.handle()) == masks.oneWorkloadCpu,
              "a new compiler was not governed between two scans");
        const std::string journal = read_file(path);
        const auto id = std::to_string(compiler.pid) + ' ' + std::to_string(started[0].creationTime);
        check(journal.rfind(empty, 0) == 0 && journal.find("C " + id) != std::string::npos &&
              journal.find("A " + id) != std::string::npos, "a change between two scans is missing from the journal");
        engine.govern_new(started, {});
        check(read_file(path) == journal, "the journal grew without a change");

        engine.step({}, {{compiler.pid, started[0]}}, 1.0);
        check(recover_owned_state(path) == 2 && untouched(), "a crash after a change between two scans was not recovered");
    }

    // tool -> shell -> nested, all started since the last scan.
    StabilityEngine engine(cfg, CpuTopology{}, true, shutdown.get());
    check(SetPriorityClass(compiler.handle(), ABOVE_NORMAL_PRIORITY_CLASS), "raise the disposable compiler");
    for (const Child* child : {&shell, &nested, &other}) {
        check(SetPriorityClass(child->handle(), IDLE_PRIORITY_CLASS), "model an inherited Idle class");
    }
    const auto chain = [&] {
        std::vector<ProcSample> samples{compiler_sample(tool, false, L"ninja.exe"), compiler_sample(shell, false, L"cmd.exe"),
                                        compiler_sample(nested, false), compiler_sample(compiler, false),
                                        compiler_sample(other, false)};
        samples[1].parentPid = tool.pid;
        samples[2].parentPid = shell.pid;
        samples[3].parentPid = tool.pid;
        return samples;
    }();
    engine.govern_new(chain, {});
    check(class_of(tool) == IDLE_PRIORITY_CLASS && class_of(compiler) == IDLE_PRIORITY_CLASS, "a new build was not throttled");
    check(class_of(shell) == lifted_compiler_class(baseline), "a new shell under a build tool stayed at Idle");
    Samples scan;
    for (const auto& sample : chain) {
        auto now = compiler_sample(sample.pid == tool.pid ? tool : sample.pid == shell.pid ? shell :
                                   sample.pid == nested.pid ? nested : sample.pid == compiler.pid ? compiler : other,
                                   false, sample.lowerName.c_str());
        now.parentPid = sample.parentPid;
        scan.emplace(now.pid, std::move(now));
    }
    // The next scan sees the compiler for the first time, at Idle and under a throttled parent. It
    // must keep the class it really had, not the one a child of that parent would have inherited.
    engine.step({}, scan, 1.0);
    check(engine.set_paused(true), "pause a new build");
    check(class_of(tool) == baseline && class_of(nested) == lifted_compiler_class(baseline),
          "pause did not restore a build that was found between two scans");
    check(class_of(compiler) == ABOVE_NORMAL_PRIORITY_CLASS, "the next scan replaced the original class of a compiler");
    check(class_of(other) == IDLE_PRIORITY_CLASS, "an Idle process of somebody else was changed");
    DeleteFileW(path.c_str());
}

// While other work starves the build, a new compiler is confined at once but throttled later.
void test_new_compiler_in_starved_build(const TestMasks& masks) {
    Child starved(L"idle"), fresh(L"idle");
    const DWORD baseline = GetPriorityClass(starved.handle());
    if (baseline != NORMAL_PRIORITY_CLASS && baseline != BELOW_NORMAL_PRIORITY_CLASS) return;
    set_mask(fresh, masks.baseline());
    auto cfg = test_config();
    cfg.throttleCompilers = true;
    UniqueHandle shutdown(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    check(!!shutdown, "create starved-build shutdown event");
    StabilityEngine engine(cfg, masks.topology(), true, shutdown.get());
    Samples scan{{starved.pid, compiler_sample(starved, true)}};
    engine.step({}, scan, 1.0);
    scan = {{starved.pid, compiler_sample(starved, true)}};
    engine.step(scan, scan, 1.0);
    check(GetPriorityClass(starved.handle()) == baseline, "a starved compiler was not lifted");

    engine.govern_new({compiler_sample(fresh, false)}, scan);
    auto next = scan;
    next.emplace(fresh.pid, compiler_sample(fresh, false));
    engine.step(scan, next, 1.0);
    check(read_mask(fresh.handle()) == masks.oneWorkloadCpu, "a new compiler in a starved build was not confined");
    check(GetPriorityClass(fresh.handle()) == baseline, "a new compiler in a starved build was throttled at first sight");
    engine.step(next, next, 1.0);
    check(GetPriorityClass(fresh.handle()) == IDLE_PRIORITY_CLASS, "the second scan did not throttle the compiler");
    check(engine.set_paused(true), "pause a starved build");
    check(GetPriorityClass(fresh.handle()) == baseline, "pause did not restore a starved build");
}

// The real worker loop, with and without a usable names-only query.
void test_guard_worker() {
    std::vector<ProcSample> probe;
    const bool haveNames = NtScanner().new_processes(probe);
    for (const bool namesWork : {true, false}) {
        if (namesWork && !haveNames) continue;
        Child already(L"idle");
        const DWORD baseline = GetPriorityClass(already.handle());
        if (baseline == IDLE_PRIORITY_CLASS) return;
        auto cfg = test_config();
        cfg.throttleCompilers = true;
        cfg.isolateInteractiveCore = false;
        ChildScanner scanner;
        if (!namesWork) scanner.scanner.set_query_for_test(&query_without_names);
        scanner.add(already, L"cl.exe");
        UniqueHandle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
        check(!!stop, "create worker stop event");
        StabilityEngine engine(cfg, CpuTopology{}, true);
        // Between scans this far apart, only the names-only check can find a new process in time.
        const int pollMs = namesWork ? 60000 : 700;
        std::jthread worker([&] { run_guard_worker(scanner, engine, stop.get(), pollMs); });
        struct StopWorker { HANDLE stop; ~StopWorker() { SetEvent(stop); } } stopWorker{stop.get()};
        check(class_becomes(already, IDLE_PRIORITY_CLASS, waitMs), "a running compiler was not governed by the first scan");
        Child late(L"idle");
        scanner.add(late, L"cl.exe");
        check(class_becomes(late, IDLE_PRIORITY_CLASS, waitMs), "a new compiler was not governed by the worker");
        if (namesWork) check(scanner.scans == 1, "the names-only check did not find the new compiler");
        else check(scanner.failedChecks <= scanner.scans + 1, "a missing names-only query is retried too often");

        check(engine.set_paused(true), "pause the worker");
        check(GetPriorityClass(already.handle()) == baseline && GetPriorityClass(late.handle()) == baseline,
              "pause did not restore what the worker changed");
        Child whilePaused(L"idle");
        scanner.add(whilePaused, L"cl.exe");
        for (const int seen = scanner.checks + scanner.scans; scanner.checks + scanner.scans < seen + 3; ) Sleep(10);
        check(GetPriorityClass(whilePaused.handle()) == baseline && GetPriorityClass(late.handle()) == baseline,
              "the worker changed a process after a pause");
        const auto asked = GetTickCount64();
        SetEvent(stop.get());
        worker.join();
        check(GetTickCount64() - asked < waitMs, "the worker did not stop promptly");
    }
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
        test_compiler_throttle();
        test_starvation_relief();
        test_runaway_thread();
        test_new_process_list();
        test_guard_worker();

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
        test_first_sight(masks);
        test_govern_new(masks);
        test_new_compiler_in_starved_build(masks);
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
