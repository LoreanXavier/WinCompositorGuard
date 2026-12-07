// Exercise the real engine and handoff helpers without starting the daemon or installer.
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
        : process_(nullptr, CloseHandle) {
        const auto image = get_self_exe_path();
        std::wstring command = L"\"" + image + L"\" " + args;
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION process{};
        check(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &startup, &process), "create disposable child");
        process_.reset(process.hProcess);
        CloseHandle(process.hThread);
        pid = process.dwProcessId;
    }

    ~Child() {
        if (WaitForSingleObject(process_.get(), 0) == WAIT_TIMEOUT) {
            TerminateProcess(process_.get(), 1);
            WaitForSingleObject(process_.get(), waitMs);
        }
    }

    HANDLE handle() const { return process_.get(); }
    uint32_t pid = 0;

private:
    UniqueHandle process_;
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

void test_affinity(const TestMasks& masks) {
    Child workload(L"idle");
    auto cfg = test_config();
    StabilityEngine engine(cfg, masks.topology(), true);
    Samples samples{{workload.pid, sample_for(workload.pid)}};
    auto step = [&] { engine.step(samples, samples, 1.0, {}); };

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
    Child compositor(L"idle");
    auto compositorSample = sample_for(compositor.pid);
    compositorSample.lowerName = L"dwm.exe";
    samples.emplace(compositor.pid, std::move(compositorSample));
    set_mask(compositor, masks.baseline());
    step();
    check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "workload restriction widened");
    check(read_mask(compositor.handle()) == masks.reserved, "compositor lane was not applied");
    check(engine.restart_dwm_cleanly(compositor.pid), "restart disposable compositor stand-in");
    check(WaitForSingleObject(compositor.handle(), waitMs) == WAIT_OBJECT_0, "stand-in exited");
    engine.step(samples, {}, 1.0, {});
    check(engine.total_affinity_isolated() == 1, "restart or incomplete scan discarded live ownership");
    check(engine.set_paused(true), "restore after restart and incomplete scan");
    check(read_mask(workload.handle()) == masks.baseline(), "original restricted mask was not restored");
    samples.erase(compositor.pid);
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

int run_peer(const std::string& mode, const std::wstring& prefix, uint32_t workloadPid, DWORD_PTR lane) {
    DaemonMutex daemonMutex((prefix + L"-mutex").c_str());
    check(daemonMutex.acquire(0) == WAIT_OBJECT_0, "stand-in owns its daemon mutex");
    UniqueHandle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L"-ready").c_str()), CloseHandle);
    check(!!ready, "open peer ready event");
    if (mode == "legacy") {
        check(SetEvent(ready.get()), "publish legacy stand-in readiness");
        Sleep(INFINITE);
    }

    UniqueHandle request(CreateEventW(nullptr, TRUE, FALSE, (prefix + L"-shutdown").c_str()), CloseHandle);
    check(!!request, "create peer shutdown channel");
    auto cfg = test_config();
    CpuTopology topo{};
    topo.workloadLaneMask = lane;
    StabilityEngine engine(cfg, topo, false);
    if (mode == "cooperative" || mode == "crash") {
        Samples samples{{workloadPid, sample_for(workloadPid)}};
        engine.step(samples, samples, 1.0, {});
        check(engine.total_affinity_isolated() == 1, "stand-in applied workload affinity");
    }
    check(SetEvent(ready.get()), "publish peer readiness");
    check(WaitForSingleObject(request.get(), waitMs) == WAIT_OBJECT_0, "peer received shutdown request");
    if (mode == "stalled") Sleep(INFINITE);
    if (mode == "crash") ExitProcess(1);
    check(engine.set_paused(true), "peer restored affinities before releasing mutex");
    return 0;
}

void test_handoff(const TestMasks& masks, const std::wstring& mode, MaintenanceAccess expected) {
    Child workload(L"idle");
    set_mask(workload, masks.baseline());

    const auto prefix = L"Local\\WcgAffinityTest-" + std::to_wstring(GetCurrentProcessId()) + L"-" + mode;
    const auto mutexName = prefix + L"-mutex";
    const auto eventName = prefix + L"-shutdown";
    UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, (prefix + L"-ready").c_str()), CloseHandle);
    check(!!ready, "create peer ready event");
    Child peer(mode + L" " + prefix + L" " + std::to_wstring(workload.pid) +
               L" " + std::to_wstring(masks.workload()));
    check(WaitForSingleObject(ready.get(), waitMs) == WAIT_OBJECT_0, "wait for disposable peer readiness");
    if (mode == L"cooperative" || mode == L"crash") {
        check(read_mask(workload.handle()) == masks.oneWorkloadCpu, "peer owned a changed mask");
    }

    DaemonMutex maintenance(mutexName.c_str());
    const DWORD timeout = mode == L"stalled" ? 50 : waitMs;
    check(acquire_daemon_for_maintenance(maintenance, eventName.c_str(), timeout) == expected,
          "unexpected maintenance result");
    const auto expectedMask = mode == L"crash" ? masks.oneWorkloadCpu : masks.baseline();
    check(read_mask(workload.handle()) == expectedMask, "incorrect workload affinity after handoff");
    if (mode == L"cooperative") {
        DWORD result = WAIT_FAILED;
        std::thread waiter([&] {
            DaemonMutex competitor(mutexName.c_str());
            result = competitor.acquire(0);
        });
        waiter.join();
        check(result == WAIT_TIMEOUT, "maintenance did not own mutex");
    }
    if (mode == L"legacy" || mode == L"stalled") {
        check(WaitForSingleObject(peer.handle(), 0) == WAIT_TIMEOUT, "failed handoff terminated the predecessor");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "idle") {
            Sleep(INFINITE);
            return 0;
        }
        if (argc == 5) {
            return run_peer(argv[1], wide_arg(argv[2]), std::stoul(argv[3]),
                            static_cast<DWORD_PTR>(std::stoull(argv[4])));
        }
        check(argc == 1, "unexpected test invocation");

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
