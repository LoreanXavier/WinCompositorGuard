// config.ini handling (unusable values keep their defaults and are reported, never applied)
// and removal of the installed files.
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

} // namespace

int main() {
    test_valid_values();
    test_defaults();
    test_rejected_values();
    test_uninstall_removes_install_dir();
    std::cout << "Config and uninstall checks passed.\n";
    return 0;
}
