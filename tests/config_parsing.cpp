// config.ini handling (unusable values keep their defaults and are reported, never applied),
// removal of the installed files, and the console dashboard.
#include <cstdlib>

#include "../src/main.cpp"

namespace {

void check(bool condition, const char* message) {
    if (condition) return;
    std::cerr << message << '\n';
    std::exit(1);
}

std::wstring temp_config(const char* text) {
    wchar_t dir[MAX_PATH]{};
    wchar_t file[MAX_PATH]{};
    check(GetTempPathW(MAX_PATH, dir) && GetTempFileNameW(dir, L"wcg", 0, file), "create a temporary config file");
    std::ofstream out{std::filesystem::path(file), std::ios::binary | std::ios::trunc};
    out << text;
    return file;
}

bool mentions(const std::vector<std::string>& warnings, const char* key) {
    for (const auto& warning : warnings) {
        if (warning.find(key) != std::string::npos) return true;
    }
    return false;
}

void test_valid_values() {
    const auto path = temp_config(
        "# comment\n"
        "isolate_interactive_core = 0\n"
        "prefer_e_core = true\n"
        "dwm_core_mask = 0xC000\n"
        "auto_heal_mode = notify\n"
        "auto_heal_countdown_seconds = 20\n"
        "dwm_heal_seconds = 30\n"
        "auto_isolate_cpu_pct = 25\n"
        "auto_isolate_private_mb = 2048\n"
        "runaway_thread_cpu_pct = 80\n"
        "runaway_include_realtime = 1\n"
        "fix_mmcss_responsiveness = 1\n"
        "excluded_processes = OBS64.exe , ableton.exe\n"
        "hook_protected_processes = discord.exe\n");
    GuardConfig cfg{};
    std::vector<std::string> warnings;
    load_config_file(cfg, path, &warnings);
    DeleteFileW(path.c_str());

    check(warnings.empty(), "a valid config produced warnings");
    check(!cfg.isolateInteractiveCore && cfg.preferECore && cfg.customDwmCoreMask == 0xC000,
          "core isolation settings were not read");
    check(cfg.autoHealMode == AutoHealMode::Notify && cfg.autoHealCountdownSec == 20 &&
          cfg.dwmHealSeconds == 30.0, "auto-heal settings were not read");
    check(cfg.autoIsolateCpuPct == 25.0 && cfg.autoIsolatePrivMb == 2048.0 &&
          cfg.runawayThreadCpuPct == 80.0, "thresholds were not read");
    check(cfg.runawayIncludeRealtime && cfg.fixMmcssResponsiveness, "opt-in switches were not read");
    check(cfg.excludedProcs.count(L"obs64.exe") && cfg.excludedProcs.count(L"ableton.exe"),
          "process lists are trimmed and lower-cased");
    check(cfg.hookProtectedProcs.count(L"discord.exe") && cfg.hookProtectedProcs.count(L"explorer.exe"),
          "the core shell processes stay protected when the list is replaced");
}

void test_defaults() {
    const GuardConfig cfg{};
    check(!cfg.runawayIncludeRealtime, "priority 16+ threads must be opt-in");
    check(!cfg.fixMmcssResponsiveness, "the registry write must be opt-in");
}

void test_rejected_values() {
    const auto path = temp_config(
        "runaway_thread_cpu_pct = 0\n"        // would demote every time-critical thread
        "auto_isolate_cpu_pct = -5\n"         // would confine every process
        "auto_isolate_private_mb = lots\n"
        "dwm_heal_seconds = 0.5\n"            // would restart DWM on a single slow probe
        "auto_heal_countdown_seconds = 999\n"
        "auto_heal_mode = sometimes\n"
        "dwm_core_mask = banana\n"
        "throttle_compilers = maybe\n"
        "no_such_setting = 1\n");
    GuardConfig cfg{};
    const GuardConfig defaults{};
    std::vector<std::string> warnings;
    load_config_file(cfg, path, &warnings);
    DeleteFileW(path.c_str());

    check(cfg.runawayThreadCpuPct == defaults.runawayThreadCpuPct &&
          cfg.autoIsolateCpuPct == defaults.autoIsolateCpuPct &&
          cfg.autoIsolatePrivMb == defaults.autoIsolatePrivMb &&
          cfg.dwmHealSeconds == defaults.dwmHealSeconds &&
          cfg.autoHealCountdownSec == defaults.autoHealCountdownSec,
          "an out-of-range number replaced its default");
    check(cfg.autoHealMode == defaults.autoHealMode && cfg.customDwmCoreMask == 0 &&
          cfg.throttleCompilers == defaults.throttleCompilers, "an unrecognised value replaced its default");
    check(warnings.size() == 9, "every rejected line must be reported exactly once");
    for (const char* key : {"runaway_thread_cpu_pct", "auto_isolate_cpu_pct", "auto_isolate_private_mb",
                            "dwm_heal_seconds", "auto_heal_countdown_seconds", "auto_heal_mode",
                            "dwm_core_mask", "throttle_compilers", "no_such_setting"}) {
        check(mentions(warnings, key), "a rejected setting is missing from the warnings");
    }
}

void touch(const std::wstring& path) {
    std::ofstream out{std::filesystem::path(path), std::ios::binary | std::ios::trunc};
    out << "x";
    check(static_cast<bool>(out), "create a stand-in file");
}

// --uninstall removes what --install created, and nothing it did not create.
void test_uninstall_removes_install_dir() {
    wchar_t tempDir[MAX_PATH]{};
    check(GetTempPathW(MAX_PATH, tempDir) != 0, "locate the temporary directory");
    const std::wstring dir = std::wstring(tempDir) + L"wcg-uninstall-test-" + std::to_wstring(GetCurrentProcessId());
    const auto exists = [](const std::wstring& path) {
        return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    };

    check(CreateDirectoryW(dir.c_str(), nullptr), "create a stand-in install directory");
    for (const wchar_t* name : {L"\\WinCompositorGuard.exe", L"\\WinCompositorGuard.exe.old",
                                L"\\owned-state.journal", L"\\owned-state.journal.tmp"}) {
        touch(dir + name);
    }
    check(remove_install_dir(dir) && !exists(dir), "the install directory was not removed");

    check(CreateDirectoryW(dir.c_str(), nullptr), "create a second stand-in install directory");
    touch(dir + L"\\WinCompositorGuard.exe");
    touch(dir + L"\\notes.txt");
    check(!remove_install_dir(dir), "a directory holding someone else's file was reported as removed");
    check(!exists(dir + L"\\WinCompositorGuard.exe") && exists(dir + L"\\notes.txt"),
          "uninstall must delete its own files and leave others alone");
    DeleteFileW((dir + L"\\notes.txt").c_str());
    RemoveDirectoryW(dir.c_str());
}

std::string dashboard_text(const CompositorStats& comp, bool cpuMeasured) {
    GuardConfig cfg{};
    cfg.monitorOnly = true;
    const CpuTopology topo{};
    StabilityEngine engine(cfg, topo, false);
    std::ostringstream text;
    auto* const console = std::cout.rdbuf(text.rdbuf());
    print_dashboard(cfg, topo, false, false, comp, TickSummary{}, engine, /*clearScreen=*/false, cpuMeasured);
    std::cout.rdbuf(console);
    return text.str();
}

void test_dashboard_before_first_measurement() {
    const auto has = [](const std::string& text, const char* part) { return text.find(part) != std::string::npos; };
    const auto early = dashboard_text({}, false);
    check(has(early, "System Load  : measuring...") && has(early, "MPO Overlays: measuring...") &&
          has(early, "DwmFlush()      : measuring...") && has(early, "dwm.exe         : measuring..."),
          "the first frame must say what is still being measured");
    check(!has(early, "0.0%") && !has(early, "PID 0") && !has(early, "(none)") && !has(early, "DISABLED"),
          "the first frame must not show figures nobody measured");

    CompositorStats comp{};
    comp.valid = true;
    comp.dwmHz = comp.dwmTargetHz = 60.0;
    const auto full = dashboard_text(comp, true);
    check(!has(full, "measuring...") && has(full, "0.0% total CPU") && has(full, "[HEALTHY]") && has(full, "(none)"),
          "a measured frame must show every figure");
}

void test_dashboard_interval() {
    int probes = 0;
    int draws = 0;
    bool drawn = false;
    const auto draw = [&](const CompositorStats& comp) {
        check(comp.valid, "drew a probe that is not valid");
        ++draws;
    };
    const auto never = [&] { return CompositorStats{}; };
    const auto third = [&] {
        CompositorStats comp{};
        comp.valid = ++probes >= 3;
        return comp;
    };
    double start = qpc_now_ms();
    wait_dashboard_interval(50, drawn, never, draw);
    check(!drawn && draws == 0 && qpc_now_ms() - start >= 50.0, "without a probe the interval passes unchanged");

    start = qpc_now_ms();
    wait_dashboard_interval(2000, drawn, third, draw);
    check(drawn && draws == 1 && probes == 3, "the first valid probe is drawn once, as soon as it arrives");
    check(qpc_now_ms() - start >= 2000.0, "the early frame must not shorten the CPU measurement");

    start = qpc_now_ms();
    wait_dashboard_interval(50, drawn, third, draw);
    check(draws == 1 && probes == 3 && qpc_now_ms() - start >= 50.0, "later intervals draw nothing extra");
}

// Runs in a child with its own hidden console, because the test's output is usually redirected.
int console_child() {
    attach_or_alloc_console(false);
    UniqueHandle screen(CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, 0, nullptr), CloseHandle);
    const auto column = [&] {
        CONSOLE_SCREEN_BUFFER_INFO info{};
        return GetConsoleScreenBufferInfo(screen.get(), &info) ? static_cast<int>(info.dwCursorPosition.X) : -1;
    };
    const auto line = [&] {
        CONSOLE_SCREEN_BUFFER_INFO info{};
        char text[16]{};
        DWORD read = 0;
        if (GetConsoleScreenBufferInfo(screen.get(), &info)) {
            ReadConsoleOutputCharacterA(screen.get(), text, 5, COORD{0, info.dwCursorPosition.Y}, &read);
        }
        return std::string(text);
    };
    if (column() != 0) return 10;
    std::cout << "ab" << 1;
    if (column() != 0) return 11; // written piece by piece
    std::cerr << "zz";
    if (line() != "ab1zz") return 12; // lost, or behind the error text
    std::cout << '\n';
    for (int i = 0; i < 2000; ++i) std::cout << "a frame larger than the output buffer .........\n";
    std::cout << "end" << 42;
    std::cout.flush();
    if (line() != "end42") return 13;
    return 0;
}

void test_console_output_is_buffered() {
    std::wstring command = L"\"" + get_self_exe_path() + L"\" --console-child";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    check(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                         &startup, &child) != FALSE, "start the console child");
    CloseHandle(child.hThread);
    UniqueHandle process(child.hProcess, CloseHandle);
    if (WaitForSingleObject(process.get(), 15000) != WAIT_OBJECT_0) {
        TerminateProcess(process.get(), 1);
        check(false, "the console child timed out");
    }
    DWORD code = 1;
    GetExitCodeProcess(process.get(), &code);
    if (code != 0) std::cerr << "console child exit code " << code << '\n';
    check(code == 0, "console output must be buffered, complete and in order");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--console-child") == 0) return console_child();
    test_valid_values();
    test_defaults();
    test_rejected_values();
    test_uninstall_removes_install_dir();
    test_dashboard_before_first_measurement();
    test_dashboard_interval();
    test_console_output_is_buffered();
    std::cout << "Config, uninstall and console checks passed.\n";
    return 0;
}
