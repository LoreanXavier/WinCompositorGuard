#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <winternl.h>
#include <dwmapi.h>
#include <dxgi.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ---------------------------------------------------------------------------
// WinCompositorGuard v1.0
// Standalone, zero-dependency Windows 10/11 compositor & input stability daemon.
//   - Single executable: System Tray UI + headless daemon + CLI inspector + installer
//   - Dynamic hybrid/homogeneous CPU topology detection (Intel P/E + AMD Ryzen)
//   - Automatic heavy workload isolation off the reserved interactive physical core
//   - WDDM kernel GPU priority enforcement (D3DKMTSetProcessSchedulingPriorityClass)
//   - Surgical runaway Priority >= 15 thread neutralizer
//   - Shell & global WH_KEYBOARD_LL/WH_MOUSE_LL anti-demotion protection
//   - Optional automatic DWM leak/collapse recovery
//   - Zero DLL injection, zero kernel drivers, anti-cheat safe
// ---------------------------------------------------------------------------

inline constexpr const wchar_t* APP_NAME         = L"WinCompositorGuard";
inline constexpr const wchar_t* APP_VERSION_W    = L"1.0.0";
inline constexpr const char*    APP_VERSION_A    = "1.0.0";
inline constexpr const wchar_t* TASK_NAME        = L"WinCompositorGuard";
inline constexpr const wchar_t* MUTEX_NAME       = L"Global\\WinCompositorGuard_SingleInstance_v1";

// Tray & menu IDs
constexpr UINT WM_TRAYICON             = WM_APP + 1;
constexpr UINT ID_TRAY_ICON            = 1001;
constexpr UINT ID_MENU_STATUS          = 2001;
constexpr UINT ID_MENU_DASHBOARD       = 2002;
constexpr UINT ID_MENU_AUTOSTART       = 2003;
constexpr UINT ID_MENU_AUTOHEAL        = 2004;
constexpr UINT ID_MENU_COREISO         = 2005;
constexpr UINT ID_MENU_THROTTLE        = 2006;
constexpr UINT ID_MENU_FIX_MMCSS       = 2007;
constexpr UINT ID_MENU_HEAL_DWM_NOW    = 2008;
constexpr UINT ID_MENU_OPEN_CONFIG     = 2009;
constexpr UINT ID_MENU_PAUSE           = 2010;
constexpr UINT ID_MENU_EXIT            = 2011;
constexpr UINT ID_MENU_AUTOUPDATE      = 2012;
constexpr UINT ID_MENU_CHECK_UPDATE    = 2013;

inline constexpr const wchar_t* GITHUB_REPO_W = L"LoreanXavier/WinCompositorGuard";
inline constexpr const wchar_t* TRAY_WND_CLASS = L"WinCompositorGuardTrayWnd";

// ---------------------------------------------------------------------------
// Undocumented NT & WDDM APIs resolved dynamically
// ---------------------------------------------------------------------------

enum D3DKMT_SCHEDULINGPRIORITYCLASS : int {
    D3DKMT_SCHEDULINGPRIORITYCLASS_IDLE         = 0,
    D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL = 1,
    D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL       = 2,
    D3DKMT_SCHEDULINGPRIORITYCLASS_ABOVE_NORMAL = 3,
    D3DKMT_SCHEDULINGPRIORITYCLASS_HIGH         = 4,
    D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME     = 5,
};

using PFN_D3DKMTSetProcessSchedulingPriorityClass = LONG(WINAPI*)(HANDLE, D3DKMT_SCHEDULINGPRIORITYCLASS);
using PFN_NtQuerySystemInformation                = LONG(WINAPI*)(ULONG, PVOID, ULONG, PULONG);
using PFN_SetProcessInformation                   = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);

#ifndef ProcessPowerThrottling
#define ProcessPowerThrottling ((PROCESS_INFORMATION_CLASS)4)
#endif
#ifndef PROCESS_POWER_THROTTLING_CURRENT_VERSION
#define PROCESS_POWER_THROTTLING_CURRENT_VERSION 1
#endif
#ifndef PROCESS_POWER_THROTTLING_EXECUTION_SPEED
#define PROCESS_POWER_THROTTLING_EXECUTION_SPEED 0x1
#endif
#ifndef PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
#define PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION 0x4
#endif

struct WCG_PROCESS_POWER_THROTTLING_STATE {
    ULONG Version;
    ULONG ControlMask;
    ULONG StateMask;
};

#pragma pack(push, 8)
struct WCG_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};

struct WCG_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    WCG_CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
};

struct WCG_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    WCG_SYSTEM_THREAD_INFORMATION Threads[1];
};
#pragma pack(pop)

// ---------------------------------------------------------------------------
// Utility Helpers
// ---------------------------------------------------------------------------

static std::wstring to_lower(std::wstring s) {
    for (auto& ch : s) ch = static_cast<wchar_t>(std::towlower(ch));
    return s;
}

static std::wstring trim_w(const std::wstring& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::iswspace(s[a])) ++a;
    while (b > a && std::iswspace(s[b - 1])) --b;
    return s.substr(a, b - a);
}

static std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), sz, nullptr, nullptr);
    return out;
}

static std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(sz, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), sz);
    return out;
}

static std::wstring get_self_exe_path() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(wchar_t)));
    return std::wstring(buf, n);
}

static std::wstring get_appdata_dir() {
    wchar_t path[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\WinCompositorGuard";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return L".";
}

static bool enable_privilege(const wchar_t* privName) {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, privName, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
            ok = (GetLastError() == ERROR_SUCCESS);
        }
    }
    CloseHandle(hToken);
    return ok;
}

static bool is_running_elevated() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = sizeof(elev);
    bool elevated = false;
    if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &sz)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(hToken);
    return elevated;
}

static double qpc_now_ms() {
    static double invFreqMs = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return 1000.0 / static_cast<double>(f.QuadPart);
    }();
    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    return static_cast<double>(c.QuadPart) * invFreqMs;
}

static int run_hidden_command(const std::wstring& cmdLine) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmdLine;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

// ---------------------------------------------------------------------------
// Universal CPU Topology Discovery (Intel P/E Hybrid + AMD Ryzen)
// ---------------------------------------------------------------------------

struct CpuTopology {
    int physicalCores = 0;
    int perfCores = 0;
    int logicalProcessors = 0;
    bool isHybrid = false;
    DWORD_PTR fullMask = 0;
    DWORD_PTR interactiveLaneMask = 0; // Reserved physical P-core for DWM + input
    DWORD_PTR workloadLaneMask = 0;    // Remaining cores for games/apps/compilers
};

static CpuTopology detect_cpu_topology() {
    CpuTopology topo{};
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    std::vector<uint8_t> buf(len);
    if (len > 0 && GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
            &len)) {
        struct CoreEntry {
            DWORD_PTR mask;
            BYTE effClass;
        };
        std::vector<CoreEntry> cores;
        BYTE maxEff = 0;
        BYTE minEff = 255;

        size_t off = 0;
        while (off < len) {
            auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
            if (info->Relationship == RelationProcessorCore && info->Processor.GroupCount > 0) {
                DWORD_PTR mask = info->Processor.GroupMask[0].Mask;
                BYTE eff = info->Processor.EfficiencyClass;
                cores.push_back({mask, eff});
                topo.fullMask |= mask;
                if (eff > maxEff) maxEff = eff;
                if (eff < minEff) minEff = eff;
            }
            off += info->Size;
        }

        topo.physicalCores = (int)cores.size();
        topo.isHybrid = (maxEff != minEff);
        for (int i = 0; i < 64; ++i) {
            if ((topo.fullMask >> i) & 1ULL) topo.logicalProcessors++;
        }

        std::vector<DWORD_PTR> perfMasks;
        for (const auto& c : cores) {
            if (!topo.isHybrid || c.effClass == maxEff) {
                perfMasks.push_back(c.mask);
            }
        }
        topo.perfCores = (int)perfMasks.size();

        if (topo.physicalCores >= 4 && !perfMasks.empty()) {
            // Pick the last P-core (on Intel hybrid, avoids E-cores; on AMD single/dual-CCD,
            // picks the last physical core so Core 0 stays free for system DPCs/ISRs).
            // On dual-CCD Ryzen (12/16 cores), pick the last core of the first 8-core CCD (index 7)
            // so DWM stays on the primary low-latency CCD / V-Cache CCD.
            size_t chosenIdx = perfMasks.size() - 1;
            if (!topo.isHybrid && perfMasks.size() >= 12) {
                chosenIdx = (perfMasks.size() / 2) - 1;
            }
            topo.interactiveLaneMask = perfMasks[chosenIdx];
            topo.workloadLaneMask = topo.fullMask & ~topo.interactiveLaneMask;
        } else {
            topo.interactiveLaneMask = topo.fullMask;
            topo.workloadLaneMask = topo.fullMask;
        }
    } else {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        topo.logicalProcessors = (int)si.dwNumberOfProcessors;
        topo.physicalCores = std::max(1, topo.logicalProcessors / 2);
        topo.perfCores = topo.physicalCores;
        topo.fullMask = (topo.logicalProcessors >= 64) ? ~DWORD_PTR(0) : ((DWORD_PTR(1) << topo.logicalProcessors) - 1);
        topo.interactiveLaneMask = topo.fullMask;
        topo.workloadLaneMask = topo.fullMask;
    }
    return topo;
}

// ---------------------------------------------------------------------------
// Configuration (config.ini in %LOCALAPPDATA%\WinCompositorGuard)
// ---------------------------------------------------------------------------

struct GuardConfig {
    bool monitorOnly = false;
    bool paused = false;
    bool autoHealDwm = true;
    bool autoUpdate = true;
    bool isolateInteractiveCore = true;
    bool neutralizeRunawayPrio15 = true;
    bool enforceGpuPriorities = true;
    bool protectShellAndHooks = true;
    bool throttleCompilers = true;
    int pollIntervalMs = 1000;

    // Automatic dynamic workload detection thresholds (no hardcoded game list needed)
    double autoIsolateCpuPct = 12.0;    // % of 1 core
    double autoIsolatePrivMb = 512.0;   // MB private commit
    double runawayThreadCpuPct = 65.0;
    int runawayTicksBeforeDemote = 2;
    double dwmHealCpuThreshold = 88.0;
    double dwmHealHzRatio = 0.35;
    int dwmHealTicks = 12;

    // Protected OS interactive processes (never isolated away from Interactive Core, never demoted)
    std::unordered_set<std::wstring> interactiveLaneProcs = {
        L"dwm.exe", L"csrss.exe", L"sihost.exe", L"explorer.exe",
        L"textinputhost.exe", L"shellexperiencehost.exe",
        L"startmenuexperiencehost.exe", L"ctfmon.exe",
        L"applicationframehost.exe", L"searchhost.exe", L"wincompositorguard.exe"
    };

    // Never touch threads of core OS & real-time audio engine
    std::unordered_set<std::wstring> runawayImmuneProcs = {
        L"system", L"dwm.exe", L"csrss.exe", L"audiodg.exe",
        L"smss.exe", L"wininit.exe", L"services.exe", L"lsass.exe", L"winlogon.exe"
    };

    // Background compilers / build tools automatically throttled to IDLE + EcoQoS
    std::unordered_set<std::wstring> compilerThrottleProcs = {
        L"rustc.exe", L"clippy-driver.exe", L"cargo.exe", L"cl.exe",
        L"link.exe", L"lld.exe", L"lld-link.exe", L"gcc.exe", L"g++.exe",
        L"clang.exe", L"clang++.exe", L"msbuild.exe", L"ninja.exe",
        L"nasm.exe", L"vctip.exe", L"build-script-build.exe"
    };

    // Background GPU/compute/sensor apps capped to BELOW_NORMAL WDDM GPU scheduling (when not foreground)
    std::unordered_set<std::wstring> lowGpuPrioProcs = {
        L"python.exe", L"pythonw.exe", L"ollama.exe", L"llama-server.exe",
        L"ffmpeg.exe", L"handbrakecli.exe", L"hwinfo64.exe", L"hwinfo32.exe",
        L"iriunwebcam.exe", L"nvcontainer.exe"
    };

    // Processes whose priority must never drop below Normal (shell + common global hook holders)
    std::unordered_set<std::wstring> hookProtectedProcs = {
        L"sihost.exe", L"explorer.exe", L"textinputhost.exe",
        L"shellexperiencehost.exe", L"ctfmon.exe", L"autohotkey.exe",
        L"autohotkey64.exe", L"discord.exe", L"gravecord.exe", L"vesktop.exe"
    };

    // User-defined exclusions (never touch affinity or priority)
    std::unordered_set<std::wstring> excludedProcs;
};

static std::wstring get_config_path() {
    return get_appdata_dir() + L"\\config.ini";
}

static void parse_csv_into(const std::wstring& val, std::unordered_set<std::wstring>& dst) {
    std::wstringstream ss(val);
    std::wstring item;
    while (std::getline(ss, item, L',')) {
        item = to_lower(trim_w(item));
        if (!item.empty()) dst.insert(item);
    }
}

static void write_default_config_if_missing(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return;
    std::ofstream f(wide_to_utf8(path));
    if (!f) return;
    f << "# WinCompositorGuard configuration\n"
      << "# Restart WinCompositorGuard or toggle from the tray menu after editing.\n\n"
      << "isolate_interactive_core = 1\n"
      << "auto_heal_dwm = 1\n"
      << "auto_update = 1\n"
      << "neutralize_runaway_prio15 = 1\n"
      << "enforce_gpu_priorities = 1\n"
      << "protect_shell_and_hooks = 1\n"
      << "throttle_compilers = 1\n"
      << "auto_isolate_cpu_pct = 12\n"
      << "auto_isolate_private_mb = 512\n"
      << "runaway_thread_cpu_pct = 65\n"
      << "# Comma-separated process names to never modify (e.g. obs64.exe,ableton.exe)\n"
      << "excluded_processes =\n"
      << "# Extra processes to cap at BELOW_NORMAL WDDM GPU priority when unfocused\n"
      << "extra_low_gpu_processes =\n"
      << "# Extra processes with global keyboard/mouse hooks to protect from Idle demotion\n"
      << "extra_hook_protected =\n";
}

static void load_config_file(GuardConfig& cfg) {
    std::wstring path = get_config_path();
    write_default_config_if_missing(path);
    std::ifstream f(wide_to_utf8(path));
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        std::wstring wl = trim_w(utf8_to_wide(line));
        if (wl.empty() || wl[0] == L'#' || wl[0] == L';') continue;
        size_t eq = wl.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = to_lower(trim_w(wl.substr(0, eq)));
        std::wstring val = trim_w(wl.substr(eq + 1));
        auto asBool = [&]() { return val == L"1" || to_lower(val) == L"true"; };
        try {
            if (key == L"isolate_interactive_core") cfg.isolateInteractiveCore = asBool();
            else if (key == L"auto_heal_dwm") cfg.autoHealDwm = asBool();
            else if (key == L"auto_update") cfg.autoUpdate = asBool();
            else if (key == L"neutralize_runaway_prio15") cfg.neutralizeRunawayPrio15 = asBool();
            else if (key == L"enforce_gpu_priorities") cfg.enforceGpuPriorities = asBool();
            else if (key == L"protect_shell_and_hooks") cfg.protectShellAndHooks = asBool();
            else if (key == L"throttle_compilers") cfg.throttleCompilers = asBool();
            else if (key == L"auto_isolate_cpu_pct") cfg.autoIsolateCpuPct = std::stod(val);
            else if (key == L"auto_isolate_private_mb") cfg.autoIsolatePrivMb = std::stod(val);
            else if (key == L"runaway_thread_cpu_pct") cfg.runawayThreadCpuPct = std::stod(val);
            else if (key == L"excluded_processes") parse_csv_into(val, cfg.excludedProcs);
            else if (key == L"extra_low_gpu_processes") parse_csv_into(val, cfg.lowGpuPrioProcs);
            else if (key == L"extra_hook_protected") parse_csv_into(val, cfg.hookProtectedProcs);
        } catch (...) {}
    }
}

// ---------------------------------------------------------------------------
// Scheduled Task & MMCSS Helpers (Built-in One-Click Install/Uninstall)
// ---------------------------------------------------------------------------

static bool is_autostart_installed() {
    return run_hidden_command(L"schtasks.exe /Query /TN \"WinCompositorGuard\"") == 0;
}

static std::wstring xml_escape_w(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        if (c == L'&') out += L"&amp;";
        else if (c == L'<') out += L"&lt;";
        else if (c == L'>') out += L"&gt;";
        else if (c == L'"') out += L"&quot;";
        else out += c;
    }
    return out;
}

static bool write_utf16le_file(const std::wstring& path, const std::wstring& content) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint16_t bom = 0xFEFF;
    DWORD written = 0;
    BOOL ok = WriteFile(h, &bom, sizeof(bom), &written, nullptr);
    if (ok && !content.empty()) {
        ok = WriteFile(h, content.data(), (DWORD)(content.size() * sizeof(wchar_t)), &written, nullptr);
    }
    CloseHandle(h);
    return ok != FALSE;
}

static void stop_other_instances_gracefully() {
    // 1. Politely close any existing tray window so it calls NIM_DELETE (zero ghost tray icons)
    if (HWND hOld = FindWindowW(TRAY_WND_CLASS, nullptr)) {
        DWORD oldPid = 0;
        GetWindowThreadProcessId(hOld, &oldPid);
        if (oldPid != 0 && oldPid != GetCurrentProcessId()) {
            PostMessageW(hOld, WM_CLOSE, 0, 0);
            HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, oldPid);
            if (hProc) {
                WaitForSingleObject(hProc, 1800);
                CloseHandle(hProc);
            } else {
                Sleep(400);
            }
        }
    }
    // 2. Fallback hard stop for any headless/stuck older instance
    run_hidden_command(L"taskkill.exe /F /IM WinCompositorGuard.exe /FI \"PID ne " + std::to_wstring(GetCurrentProcessId()) + L"\"");
    Sleep(250);
}

static bool copy_file_with_retry(const std::wstring& src, const std::wstring& dst) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) return true;
        // If destination is briefly locked, try renaming it to .old first
        std::wstring oldDst = dst + L".old";
        DeleteFileW(oldDst.c_str());
        MoveFileExW(dst.c_str(), oldDst.c_str(), MOVEFILE_REPLACE_EXISTING);
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) return true;
        Sleep(250);
    }
    return false;
}

static bool launch_detached(const std::wstring& exePath, const std::wstring& args) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exePath + L"\" " + args;
    DWORD flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB;
    BOOL ok = CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                             flags, nullptr, nullptr, &si, &pi);
    if (!ok) {
        ok = CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi);
    }
    if (!ok) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

static bool install_autostart_task(const std::wstring& exePath, std::wstring* outInstalledExe = nullptr) {
    std::wstring targetDir = get_appdata_dir();
    std::wstring targetExe = targetDir + L"\\WinCompositorGuard.exe";
    stop_other_instances_gracefully();

    if (to_lower(exePath) != to_lower(targetExe)) {
        if (!copy_file_with_retry(exePath, targetExe)) {
            return false;
        }
    }
    if (outInstalledExe) *outInstalledExe = targetExe;

    // Build DOMAIN\Username for Task Scheduler XML (required by schtasks /XML)
    wchar_t userBuf[256]{};
    DWORD userLen = 256;
    GetUserNameW(userBuf, &userLen);
    wchar_t domBuf[256]{};
    DWORD domLen = GetEnvironmentVariableW(L"USERDOMAIN", domBuf, 256);
    std::wstring fullUser = (domLen > 0) ? (std::wstring(domBuf) + L"\\" + userBuf) : std::wstring(userBuf);

    // Windows Task Scheduler strictly requires UTF-16LE with BOM for XML import
    std::wstring xml =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <Triggers>\r\n"
        L"    <LogonTrigger>\r\n"
        L"      <Enabled>true</Enabled>\r\n"
        L"      <UserId>" + xml_escape_w(fullUser) + L"</UserId>\r\n"
        L"    </LogonTrigger>\r\n"
        L"  </Triggers>\r\n"
        L"  <Principals>\r\n"
        L"    <Principal id=\"Author\">\r\n"
        L"      <UserId>" + xml_escape_w(fullUser) + L"</UserId>\r\n"
        L"      <LogonType>InteractiveToken</LogonType>\r\n"
        L"      <RunLevel>HighestAvailable</RunLevel>\r\n"
        L"    </Principal>\r\n"
        L"  </Principals>\r\n"
        L"  <Settings>\r\n"
        L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        L"    <Priority>5</Priority>\r\n"
        L"    <RestartOnFailure>\r\n"
        L"      <Interval>PT1M</Interval>\r\n"
        L"      <Count>3</Count>\r\n"
        L"    </RestartOnFailure>\r\n"
        L"  </Settings>\r\n"
        L"  <Actions Context=\"Author\">\r\n"
        L"    <Exec>\r\n"
        L"      <Command>" + xml_escape_w(targetExe) + L"</Command>\r\n"
        L"      <Arguments>--tray</Arguments>\r\n"
        L"    </Exec>\r\n"
        L"  </Actions>\r\n"
        L"</Task>\r\n";

    std::wstring xmlPath = targetDir + L"\\task.xml";
    int rc = -1;
    if (write_utf16le_file(xmlPath, xml)) {
        rc = run_hidden_command(L"schtasks.exe /Create /TN \"WinCompositorGuard\" /XML \"" + xmlPath + L"\" /F");
        DeleteFileW(xmlPath.c_str());
    }
    if (rc != 0) {
        // Fallback: direct schtasks CLI if XML import fails on a non-standard domain/account
        std::wstring fallback = L"schtasks.exe /Create /TN \"WinCompositorGuard\" /TR \"\\\"" +
                                targetExe + L"\\\" --tray\" /SC ONLOGON /RL HIGHEST /F";
        rc = run_hidden_command(fallback);
    }
    return rc == 0;
}

static bool uninstall_autostart_task() {
    return run_hidden_command(L"schtasks.exe /Delete /TN \"WinCompositorGuard\" /F") == 0;
}

static int read_mmcss_responsiveness() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
            0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return -1;
    }
    DWORD val = 20, sz = sizeof(val), type = 0;
    LSTATUS st = RegQueryValueExW(hKey, L"SystemResponsiveness", nullptr, &type, (LPBYTE)&val, &sz);
    RegCloseKey(hKey);
    return (st == ERROR_SUCCESS) ? (int)val : -1;
}

static bool fix_mmcss_responsiveness() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
            0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD val = 10;
    LSTATUS st = RegSetValueExW(hKey, L"SystemResponsiveness", 0, REG_DWORD, (const BYTE*)&val, sizeof(val));
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

// ---------------------------------------------------------------------------
// Live Compositor & VBlank Benchmark Thread
// ---------------------------------------------------------------------------

struct CompositorStats {
    double dwmAvgMs = 0.0;
    double dwmP95Ms = 0.0;
    double dwmMaxMs = 0.0;
    double dwmHz = 0.0;
    double vblankAvgMs = 0.0;
    double vblankHz = 0.0;
    uint32_t displayModeHz = 0;
    bool mpoSupported = false;
    bool valid = false;
};

class CompositorMonitor {
public:
    void start(bool lowOverhead = false) {
        lowOverhead_.store(lowOverhead);
        running_.store(true);
        worker_ = std::thread([this]() { loop(); });
    }
    void set_low_overhead(bool v) { lowOverhead_.store(v); }
    void stop() {
        running_.store(false);
        if (worker_.joinable()) worker_.join();
    }
    CompositorStats snapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        return stats_;
    }

private:
    void loop() {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        DEVMODEW dm{};
        dm.dmSize = sizeof(dm);
        uint32_t modeHz = 60;
        if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 0) {
            modeHz = dm.dmDisplayFrequency;
        }

        IDXGIFactory1* factory = nullptr;
        IDXGIAdapter1* adapter = nullptr;
        IDXGIOutput* output = nullptr;
        bool mpo = false;
        if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), (void**)&factory)) && factory) {
            if (SUCCEEDED(factory->EnumAdapters1(0, &adapter)) && adapter) {
                if (SUCCEEDED(adapter->EnumOutputs(0, &output)) && output) {
                    static const GUID IID_IDXGIOutput2_local =
                        {0x595e39d1, 0x2724, 0x4663, {0x99, 0xb1, 0xda, 0x96, 0x9d, 0xe2, 0x83, 0x64}};
                    void* out2 = nullptr;
                    if (SUCCEEDED(output->QueryInterface(IID_IDXGIOutput2_local, &out2)) && out2) {
                        using SupportsOverlaysFn = BOOL(STDMETHODCALLTYPE*)(void*);
                        auto** vtbl = *reinterpret_cast<void***>(out2);
                        auto fn = reinterpret_cast<SupportsOverlaysFn>(vtbl[23]);
                        mpo = (fn(out2) != FALSE);
                        static_cast<IUnknown*>(out2)->Release();
                    }
                }
            }
        }

        while (running_.load()) {
            // Re-read current refresh rate in case user switched modes
            if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 0) {
                modeHz = dm.dmDisplayFrequency;
            }

            std::vector<double> dwmSamples;
            dwmSamples.reserve(160);
            double tStart = qpc_now_ms();
            double windowMs = lowOverhead_.load() ? 350.0 : 600.0;
            while (running_.load() && (qpc_now_ms() - tStart) < windowMs && dwmSamples.size() < 120) {
                double t0 = qpc_now_ms();
                HRESULT hr = DwmFlush();
                double dt = qpc_now_ms() - t0;
                if (SUCCEEDED(hr) && dt > 0.05 && dt < 2000.0) {
                    dwmSamples.push_back(dt);
                } else {
                    Sleep(15);
                }
            }

            std::vector<double> vbSamples;
            if (output) {
                vbSamples.reserve(48);
                double vbStart = qpc_now_ms();
                while (running_.load() && (qpc_now_ms() - vbStart) < 140.0 && vbSamples.size() < 36) {
                    double t0 = qpc_now_ms();
                    if (SUCCEEDED(output->WaitForVBlank())) {
                        double dt = qpc_now_ms() - t0;
                        if (dt > 0.5 && dt < 100.0) vbSamples.push_back(dt);
                    } else {
                        break;
                    }
                }
            }

            CompositorStats st{};
            st.mpoSupported = mpo;
            st.displayModeHz = modeHz;
            if (!dwmSamples.empty()) {
                std::sort(dwmSamples.begin(), dwmSamples.end());
                double sum = 0;
                for (double v : dwmSamples) sum += v;
                st.dwmAvgMs = sum / dwmSamples.size();
                st.dwmHz = (st.dwmAvgMs > 0.0) ? (1000.0 / st.dwmAvgMs) : 0.0;
                st.dwmP95Ms = dwmSamples[std::min(dwmSamples.size() - 1, (size_t)(dwmSamples.size() * 0.95))];
                st.dwmMaxMs = dwmSamples.back();
                st.valid = true;
            }
            if (!vbSamples.empty()) {
                double sum = 0;
                for (double v : vbSamples) sum += v;
                st.vblankAvgMs = sum / vbSamples.size();
                st.vblankHz = (st.vblankAvgMs > 0.0) ? (1000.0 / st.vblankAvgMs) : 0.0;
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                stats_ = st;
            }
            Sleep(lowOverhead_.load() ? 2500 : 180);
        }

        if (output) output->Release();
        if (adapter) adapter->Release();
        if (factory) factory->Release();
    }

    std::atomic<bool> lowOverhead_{false};
    std::atomic<bool> running_{false};
    std::thread worker_;
    mutable std::mutex mu_;
    CompositorStats stats_{};
};

// ---------------------------------------------------------------------------
// NT Process & Thread Snapshot
// ---------------------------------------------------------------------------

struct ThreadSample {
    uint32_t tid = 0;
    int64_t totalTime100ns = 0;
    int64_t kernelTime100ns = 0;
    int32_t priority = 0;
    int32_t basePriority = 0;
    uint32_t contextSwitches = 0;
};

struct ProcSample {
    uint32_t pid = 0;
    std::wstring name;
    std::wstring lowerName;
    int64_t totalTime100ns = 0;
    int64_t kernelTime100ns = 0;
    int32_t basePriority = 0;
    uint32_t handleCount = 0;
    size_t privateBytes = 0;
    size_t workingSetBytes = 0;
    std::unordered_map<uint32_t, ThreadSample> threads;
};

class NtScanner {
public:
    NtScanner() {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        fnQuery_ = reinterpret_cast<PFN_NtQuerySystemInformation>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation")));
        buf_.resize(4 * 1024 * 1024);
    }

    std::unordered_map<uint32_t, ProcSample> snapshot() {
        std::unordered_map<uint32_t, ProcSample> out;
        if (!fnQuery_) return out;

        ULONG retLen = 0;
        while (true) {
            LONG st = fnQuery_(5, buf_.data(), (ULONG)buf_.size(), &retLen);
            if ((uint32_t)st == 0xC0000004U) {
                buf_.resize(retLen + 256 * 1024);
                continue;
            }
            if (st != 0) return out;
            break;
        }

        size_t off = 0;
        while (true) {
            auto* spi = reinterpret_cast<const WCG_SYSTEM_PROCESS_INFORMATION*>(buf_.data() + off);
            uint32_t pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->UniqueProcessId));
            if (pid != 0) {
                ProcSample ps{};
                ps.pid = pid;
                if (spi->ImageName.Buffer && spi->ImageName.Length > 0) {
                    ps.name.assign(spi->ImageName.Buffer, spi->ImageName.Length / sizeof(wchar_t));
                } else {
                    ps.name = L"System";
                }
                ps.lowerName = to_lower(ps.name);
                ps.totalTime100ns = spi->UserTime.QuadPart + spi->KernelTime.QuadPart;
                ps.kernelTime100ns = spi->KernelTime.QuadPart;
                ps.basePriority = spi->BasePriority;
                ps.handleCount = spi->HandleCount;
                ps.privateBytes = spi->PagefileUsage;
                ps.workingSetBytes = spi->WorkingSetSize;

                for (ULONG i = 0; i < spi->NumberOfThreads; ++i) {
                    const auto& ti = spi->Threads[i];
                    ThreadSample ts{};
                    ts.tid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ti.ClientId.UniqueThread));
                    ts.totalTime100ns = ti.KernelTime.QuadPart + ti.UserTime.QuadPart;
                    ts.kernelTime100ns = ti.KernelTime.QuadPart;
                    ts.priority = ti.Priority;
                    ts.basePriority = ti.BasePriority;
                    ts.contextSwitches = ti.ContextSwitches;
                    ps.threads[ts.tid] = ts;
                }
                out[pid] = std::move(ps);
            }
            if (spi->NextEntryOffset == 0) break;
            off += spi->NextEntryOffset;
        }
        return out;
    }

private:
    PFN_NtQuerySystemInformation fnQuery_ = nullptr;
    std::vector<uint8_t> buf_;
};

// ---------------------------------------------------------------------------
// Core Enforcement Engine
// ---------------------------------------------------------------------------

struct ActionLogEntry {
    std::string timestamp;
    std::string message;
};

struct TickSummary {
    double dwmCpuPct = 0.0;
    double dwmHotTidCpuPct = 0.0;
    uint32_t dwmHotTid = 0;
    uint32_t dwmPid = 0;
    double dwmPrivMb = 0.0;
    double totalCpuPct = 0.0;
    int dwmBadStreak = 0;
    std::vector<std::string> hotRunaways;
};

class StabilityEngine {
public:
    StabilityEngine(GuardConfig& cfg, const CpuTopology& topo, bool elevated)
        : cfg_(cfg), topo_(topo), elevated_(elevated) {
        HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
        if (gdi) {
            fnSetGpuPrio_ = reinterpret_cast<PFN_D3DKMTSetProcessSchedulingPriorityClass>(
                reinterpret_cast<void*>(GetProcAddress(gdi, "D3DKMTSetProcessSchedulingPriorityClass")));
        }
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) {
            fnSetProcInfo_ = reinterpret_cast<PFN_SetProcessInformation>(
                reinterpret_cast<void*>(GetProcAddress(k32, "SetProcessInformation")));
        }
    }

    TickSummary step(
        const std::unordered_map<uint32_t, ProcSample>& prev,
        const std::unordered_map<uint32_t, ProcSample>& cur,
        double dtSec,
        const CompositorStats& comp) {

        std::lock_guard<std::mutex> lk(mu_);
        TickSummary sum{};
        if (dtSec <= 0.05) return sum;

        DWORD fgPid = 0;
        if (HWND fg = GetForegroundWindow()) {
            GetWindowThreadProcessId(fg, &fgPid);
        }

        double totalCorePct = 0.0;
        std::unordered_set<uint32_t> alivePids;
        std::unordered_set<uint32_t> aliveTids;

        for (const auto& [pid, p2] : cur) {
            alivePids.insert(pid);
            auto it1 = prev.find(pid);
            if (it1 == prev.end()) continue;
            const auto& p1 = it1->second;

            double procCorePct = (p2.totalTime100ns - p1.totalTime100ns) / (dtSec * 100000.0);
            if (procCorePct < 0.0) procCorePct = 0.0;
            totalCorePct += procCorePct;
            double privMb = p2.privateBytes / (1024.0 * 1024.0);

            if (p2.lowerName == L"dwm.exe") {
                sum.dwmPid = pid;
                sum.dwmCpuPct = procCorePct;
                sum.dwmPrivMb = privMb;
                for (const auto& [tid, t2] : p2.threads) {
                    auto tit = p1.threads.find(tid);
                    if (tit == p1.threads.end()) continue;
                    double tPct = (t2.totalTime100ns - tit->second.totalTime100ns) / (dtSec * 100000.0);
                    if (tPct > sum.dwmHotTidCpuPct) {
                        sum.dwmHotTidCpuPct = tPct;
                        sum.dwmHotTid = tid;
                    }
                }
            }

            bool isExcluded = cfg_.excludedProcs.count(p2.lowerName) > 0;
            bool isInteractive = cfg_.interactiveLaneProcs.count(p2.lowerName) > 0;
            bool isImmune = cfg_.runawayImmuneProcs.count(p2.lowerName) > 0;

            // Track runaway Priority >= 15 threads
            if (cfg_.neutralizeRunawayPrio15 && !isImmune && !isExcluded) {
                for (const auto& [tid, t2] : p2.threads) {
                    aliveTids.insert(tid);
                    auto tit = p1.threads.find(tid);
                    if (tit == p1.threads.end()) continue;
                    double tPct = (t2.totalTime100ns - tit->second.totalTime100ns) / (dtSec * 100000.0);
                    if (t2.priority >= 15 && tPct >= cfg_.runawayThreadCpuPct) {
                        int streak = ++runawayStreaks_[tid];
                        std::ostringstream oss;
                        oss << wide_to_utf8(p2.name) << " (PID " << pid << ", TID " << tid
                            << ", Prio " << t2.priority << ") @ " << std::fixed << std::setprecision(1) << tPct << "%";
                        sum.hotRunaways.push_back(oss.str());

                        if (!cfg_.monitorOnly && !cfg_.paused && streak >= cfg_.runawayTicksBeforeDemote) {
                            if (demote_runaway_thread(tid, p2.name, pid, t2.priority, tPct)) {
                                totalNeutralized_++;
                            }
                        }
                    } else {
                        runawayStreaks_.erase(tid);
                    }
                }
            }

            if (cfg_.monitorOnly || cfg_.paused || isExcluded) continue;
            if (accessDeniedPids_.count(pid)) continue;

            // 1. WDDM GPU Priority Shield
            if (cfg_.enforceGpuPriorities && fnSetGpuPrio_) {
                if (p2.lowerName == L"dwm.exe") {
                    ensure_gpu_priority(pid, D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME, p2.name);
                } else if (pid != fgPid && cfg_.lowGpuPrioProcs.count(p2.lowerName)) {
                    ensure_gpu_priority(pid, D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL, p2.name);
                }
            }

            // 2. Dynamic Core Lane Isolation (no hardcoded game list needed)
            if (cfg_.isolateInteractiveCore && topo_.workloadLaneMask != topo_.fullMask) {
                if (p2.lowerName == L"dwm.exe") {
                    apply_affinity(pid, topo_.interactiveLaneMask, p2.name, /*isInteractive=*/true);
                    disable_power_throttling(pid);
                } else if (!isInteractive && !isImmune) {
                    bool isHeavy = (procCorePct >= cfg_.autoIsolateCpuPct) ||
                                   (privMb >= cfg_.autoIsolatePrivMb) ||
                                   (cfg_.compilerThrottleProcs.count(p2.lowerName) > 0) ||
                                   (cfg_.lowGpuPrioProcs.count(p2.lowerName) > 0);
                    if (isHeavy) {
                        apply_affinity(pid, topo_.workloadLaneMask, p2.name, /*isInteractive=*/false);
                    }
                }
            }

            // 3. Shell & Global Input Hook Anti-Demotion Shield
            if (cfg_.protectShellAndHooks && cfg_.hookProtectedProcs.count(p2.lowerName)) {
                if (p2.basePriority < 8) {
                    restore_normal_priority(pid, p2.name, p2.basePriority);
                }
            }

            // 4. Background Compiler Governor
            if (cfg_.throttleCompilers && cfg_.compilerThrottleProcs.count(p2.lowerName)) {
                if (p2.basePriority > 4) {
                    throttle_compiler(pid, p2.name);
                }
            }
        }

        // Prune exited PIDs/TIDs so caches stay bounded forever
        for (auto it = runawayStreaks_.begin(); it != runawayStreaks_.end(); ) {
            if (!aliveTids.count(it->first)) it = runawayStreaks_.erase(it);
            else ++it;
        }
        for (auto it = gpuPrioApplied_.begin(); it != gpuPrioApplied_.end(); ) {
            if (!alivePids.count(it->first)) it = gpuPrioApplied_.erase(it);
            else ++it;
        }
        for (auto it = affinityApplied_.begin(); it != affinityApplied_.end(); ) {
            if (!alivePids.count(it->first)) it = affinityApplied_.erase(it);
            else ++it;
        }
        for (auto it = accessDeniedPids_.begin(); it != accessDeniedPids_.end(); ) {
            if (!alivePids.count(*it)) it = accessDeniedPids_.erase(it);
            else ++it;
        }

        sum.totalCpuPct = totalCorePct / std::max(1, topo_.logicalProcessors);

        // 5. DWM Collapse Detection & Auto-Heal
        bool dwmCollapsed = false;
        double refHz = (comp.displayModeHz > 30) ? static_cast<double>(comp.displayModeHz) : comp.vblankHz;
        if (comp.valid && refHz > 30.0) {
            double ratio = comp.dwmHz / refHz;
            if (sum.dwmHotTidCpuPct >= cfg_.dwmHealCpuThreshold && ratio < cfg_.dwmHealHzRatio) {
                dwmCollapsed = true;
            }
        }
        if (dwmCollapsed) dwmBadStreak_++;
        else dwmBadStreak_ = std::max(0, dwmBadStreak_ - 1);
        sum.dwmBadStreak = dwmBadStreak_;

        if (!cfg_.monitorOnly && !cfg_.paused && cfg_.autoHealDwm &&
            dwmBadStreak_ >= cfg_.dwmHealTicks && sum.dwmPid != 0) {
            log("AUTO-HEAL: DWM stalled (" + std::to_string((int)comp.dwmHz) + "Hz / " +
                std::to_string((int)refHz) + "Hz, hotTID=" + std::to_string((int)sum.dwmHotTidCpuPct) +
                "%). Performing clean DWM reset...");
            if (restart_dwm_unlocked(sum.dwmPid)) {
                dwmBadStreak_ = 0;
                gpuPrioApplied_.clear();
                affinityApplied_.clear();
            }
        }

        lastSummary_ = sum;
        return sum;
    }

    bool restart_dwm_cleanly(uint32_t dwmPid) {
        std::lock_guard<std::mutex> lk(mu_);
        bool ok = restart_dwm_unlocked(dwmPid);
        if (ok) {
            gpuPrioApplied_.clear();
            affinityApplied_.clear();
            dwmBadStreak_ = 0;
        }
        return ok;
    }

    void reset_all_affinities_on_exit() {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [pid, _] : affinityApplied_) {
            HANDLE h = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
            if (!h) continue;
            DWORD_PTR pm = 0, sm = 0;
            if (GetProcessAffinityMask(h, &pm, &sm) && sm != 0) {
                SetProcessAffinityMask(h, sm);
            }
            CloseHandle(h);
        }
        affinityApplied_.clear();
    }

    TickSummary last_summary() const {
        std::lock_guard<std::mutex> lk(mu_);
        return lastSummary_;
    }
    std::vector<ActionLogEntry> logs_copy() const {
        std::lock_guard<std::mutex> lk(mu_);
        return logs_;
    }
    int total_neutralized() const { std::lock_guard<std::mutex> lk(mu_); return totalNeutralized_; }
    int total_gpu_enforced() const { std::lock_guard<std::mutex> lk(mu_); return (int)gpuPrioApplied_.size(); }
    int total_affinity_isolated() const { std::lock_guard<std::mutex> lk(mu_); return (int)affinityApplied_.size(); }
    void add_log(const std::string& msg) { std::lock_guard<std::mutex> lk(mu_); log(msg); }

private:
    bool restart_dwm_unlocked(uint32_t dwmPid) {
        if (!elevated_ || dwmPid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, dwmPid);
        if (!h) {
            log("OpenProcess(PROCESS_TERMINATE) on dwm.exe failed, err=" + std::to_string(GetLastError()));
            return false;
        }
        BOOL ok = TerminateProcess(h, 0);
        CloseHandle(h);
        if (ok) log("Cleanly restarted dwm.exe (Windows respawns fresh compositor in ~300ms).");
        return ok != FALSE;
    }

    void log(const std::string& msg) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        char ts[32];
        std::snprintf(ts, sizeof(ts), "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
        logs_.push_back({ts, msg});
        if (logs_.size() > 14) logs_.erase(logs_.begin());
    }

    HANDLE open_proc_cached(uint32_t pid, DWORD access) {
        HANDLE h = OpenProcess(access, FALSE, pid);
        if (!h && GetLastError() == ERROR_ACCESS_DENIED) {
            // Cache anti-cheat / PPL processes so we never touch them again
            accessDeniedPids_.insert(pid);
        }
        return h;
    }

    bool demote_runaway_thread(uint32_t tid, const std::wstring& procName, uint32_t pid, int prio, double pct) {
        HANDLE hT = OpenThread(THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!hT) return false;
        BOOL ok = SetThreadPriority(hT, THREAD_PRIORITY_BELOW_NORMAL);
        CloseHandle(hT);
        if (ok) {
            std::ostringstream oss;
            oss << "NEUTRALIZED runaway Prio-" << prio << " thread: " << wide_to_utf8(procName)
                << " PID=" << pid << " TID=" << tid << " (" << std::fixed << std::setprecision(0)
                << pct << "% core) -> BELOW_NORMAL";
            log(oss.str());
            return true;
        }
        return false;
    }

    void ensure_gpu_priority(uint32_t pid, D3DKMT_SCHEDULINGPRIORITYCLASS target, const std::wstring& procName) {
        auto it = gpuPrioApplied_.find(pid);
        if (it != gpuPrioApplied_.end() && it->second == (int)target) return;

        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION);
        if (!h) return;
        LONG nt = fnSetGpuPrio_(h, target);
        CloseHandle(h);
        if (nt == 0) {
            gpuPrioApplied_[pid] = (int)target;
            const char* label = (target == D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME) ? "REALTIME(5)" : "BELOW_NORMAL(1)";
            log("WDDM GPU Priority: " + wide_to_utf8(procName) + " (PID " + std::to_string(pid) + ") -> " + label);
        }
    }

    void apply_affinity(uint32_t pid, DWORD_PTR mask, const std::wstring& procName, bool isInteractive) {
        auto it = affinityApplied_.find(pid);
        if (it != affinityApplied_.end() && it->second == mask) return;

        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION);
        if (!h) return;
        DWORD_PTR procMask = 0, sysMask = 0;
        if (GetProcessAffinityMask(h, &procMask, &sysMask)) {
            DWORD_PTR effective = mask & sysMask;
            if (effective != 0 && procMask != effective) {
                if (SetProcessAffinityMask(h, effective)) {
                    affinityApplied_[pid] = mask;
                    std::ostringstream oss;
                    oss << "Core Lane [" << (isInteractive ? "DWM-RESERVED" : "WORKLOAD") << "]: "
                        << wide_to_utf8(procName) << " (PID " << pid << ") mask=0x" << std::hex << effective;
                    log(oss.str());
                }
            } else if (procMask == effective) {
                affinityApplied_[pid] = mask;
            }
        }
        CloseHandle(h);
    }

    void disable_power_throttling(uint32_t pid) {
        if (!fnSetProcInfo_) return;
        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION);
        if (!h) return;
        WCG_PROCESS_POWER_THROTTLING_STATE pts{};
        pts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
        pts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
        pts.StateMask = 0;
        fnSetProcInfo_(h, ProcessPowerThrottling, &pts, sizeof(pts));
        CloseHandle(h);
    }

    void restore_normal_priority(uint32_t pid, const std::wstring& procName, int oldBasePrio) {
        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION);
        if (!h) return;
        if (SetPriorityClass(h, NORMAL_PRIORITY_CLASS)) {
            log("ANTI-DEMOTION: Restored " + wide_to_utf8(procName) + " (PID " + std::to_string(pid) +
                ") from BasePrio " + std::to_string(oldBasePrio) + " -> NORMAL(8)");
        }
        CloseHandle(h);
    }

    void throttle_compiler(uint32_t pid, const std::wstring& procName) {
        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION);
        if (!h) return;
        if (SetPriorityClass(h, IDLE_PRIORITY_CLASS)) {
            if (fnSetProcInfo_) {
                WCG_PROCESS_POWER_THROTTLING_STATE pts{};
                pts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
                pts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
                pts.StateMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
                fnSetProcInfo_(h, ProcessPowerThrottling, &pts, sizeof(pts));
            }
            log("GOVERNOR: Throttled compiler " + wide_to_utf8(procName) + " (PID " + std::to_string(pid) + ") -> IDLE+EcoQoS");
        }
        CloseHandle(h);
    }

    mutable std::mutex mu_;
    GuardConfig& cfg_;
    CpuTopology topo_;
    bool elevated_ = false;
    PFN_D3DKMTSetProcessSchedulingPriorityClass fnSetGpuPrio_ = nullptr;
    PFN_SetProcessInformation fnSetProcInfo_ = nullptr;

    std::unordered_map<uint32_t, int> runawayStreaks_;
    std::unordered_map<uint32_t, int> gpuPrioApplied_;
    std::unordered_map<uint32_t, DWORD_PTR> affinityApplied_;
    std::unordered_set<uint32_t> accessDeniedPids_;
    std::vector<ActionLogEntry> logs_;
    TickSummary lastSummary_{};
    int totalNeutralized_ = 0;
    int dwmBadStreak_ = 0;
};

// ---------------------------------------------------------------------------
// Built-in Self-Updater (WinHTTP + Windows CNG SHA-256 verification)
// ---------------------------------------------------------------------------

static bool http_get_to_buffer_or_file(const std::wstring& url, std::string* outStr, const std::wstring* outFilePath) {
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;

    HINTERNET hSess = WinHttpOpen(L"WinCompositorGuard-Updater/1.0",
                                  WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) return false;

    bool ok = false;
    HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
    if (hConn) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (hReq) {
            DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
            WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));
            DWORD timeout = 15000;
            WinHttpSetOption(hReq, WINHTTP_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
            WinHttpSetOption(hReq, WINHTTP_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));

            if (WinHttpSendRequest(hReq, L"Accept: application/vnd.github+json\r\n", (DWORD)-1,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD status = 0, statusSz = sizeof(status);
                WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSz, WINHTTP_NO_HEADER_INDEX);
                if (status == 200) {
                    HANDLE hFile = INVALID_HANDLE_VALUE;
                    if (outFilePath) {
                        hFile = CreateFileW(outFilePath->c_str(), GENERIC_WRITE, 0, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    }
                    bool writeOk = (!outFilePath || hFile != INVALID_HANDLE_VALUE);
                    std::vector<char> chunk(16384);
                    while (writeOk) {
                        DWORD avail = 0;
                        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
                        DWORD toRead = std::min<DWORD>(avail, (DWORD)chunk.size());
                        DWORD read = 0;
                        if (!WinHttpReadData(hReq, chunk.data(), toRead, &read) || read == 0) break;
                        if (outStr) outStr->append(chunk.data(), read);
                        if (hFile != INVALID_HANDLE_VALUE) {
                            DWORD wr = 0;
                            if (!WriteFile(hFile, chunk.data(), read, &wr, nullptr) || wr != read) writeOk = false;
                        }
                    }
                    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
                    ok = writeOk;
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
    }
    WinHttpCloseHandle(hSess);
    return ok;
}

static std::string compute_file_sha256_hex(const std::wstring& filePath) {
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return {};

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string hex;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            std::vector<uint8_t> buf(65536);
            DWORD rd = 0;
            bool ok = true;
            while (ReadFile(hFile, buf.data(), (DWORD)buf.size(), &rd, nullptr) && rd > 0) {
                if (BCryptHashData(hHash, buf.data(), rd, 0) != 0) { ok = false; break; }
            }
            uint8_t digest[32]{};
            if (ok && BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                static const char* lut = "0123456789abcdef";
                hex.reserve(64);
                for (uint8_t b : digest) {
                    hex.push_back(lut[(b >> 4) & 0xF]);
                    hex.push_back(lut[b & 0xF]);
                }
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    CloseHandle(hFile);
    return hex;
}

static bool parse_semver(const std::string& s, int& maj, int& min, int& pat) {
    size_t i = (!s.empty() && (s[0] == 'v' || s[0] == 'V')) ? 1 : 0;
    maj = min = pat = 0;
    return std::sscanf(s.c_str() + i, "%d.%d.%d", &maj, &min, &pat) >= 2;
}

static bool is_newer_version(const std::string& remoteTag, const std::string& localVer) {
    int r1, r2, r3, l1, l2, l3;
    if (!parse_semver(remoteTag, r1, r2, r3) || !parse_semver(localVer, l1, l2, l3)) return false;
    if (r1 != l1) return r1 > l1;
    if (r2 != l2) return r2 > l2;
    return r3 > l3;
}

static std::string extract_json_string(const std::string& json, const std::string& key, size_t startPos = 0) {
    std::string needle = "\"" + key + "\"";
    size_t p = json.find(needle, startPos);
    if (p == std::string::npos) return {};
    p = json.find(':', p + needle.size());
    if (p == std::string::npos) return {};
    p = json.find('"', p + 1);
    if (p == std::string::npos) return {};
    size_t end = p + 1;
    while (end < json.size()) {
        if (json[end] == '\\') { end += 2; continue; }
        if (json[end] == '"') break;
        ++end;
    }
    return (end < json.size()) ? json.substr(p + 1, end - (p + 1)) : std::string{};
}

static std::string find_asset_url(const std::string& json, const std::string& assetName) {
    std::string needle = "\"name\":\"" + assetName + "\"";
    size_t p = json.find(needle);
    if (p == std::string::npos) {
        needle = "\"name\": \"" + assetName + "\"";
        p = json.find(needle);
    }
    if (p == std::string::npos) return {};
    return extract_json_string(json, "browser_download_url", p);
}

enum class UpdateResult { UpToDate, UpdatedRestarting, Failed };

static UpdateResult check_and_apply_self_update(std::string* outNewTag = nullptr) {
    std::string apiJson;
    std::wstring apiUrl = std::wstring(L"https://api.github.com/repos/") + GITHUB_REPO_W + L"/releases/latest";
    if (!http_get_to_buffer_or_file(apiUrl, &apiJson, nullptr)) return UpdateResult::Failed;

    std::string tag = extract_json_string(apiJson, "tag_name");
    if (tag.empty()) return UpdateResult::Failed;
    if (outNewTag) *outNewTag = tag;
    if (!is_newer_version(tag, APP_VERSION_A)) return UpdateResult::UpToDate;

    std::string exeUrl = find_asset_url(apiJson, "WinCompositorGuard.exe");
    std::string sumUrl = find_asset_url(apiJson, "SHA256SUMS.txt");
    if (exeUrl.empty() || sumUrl.empty()) return UpdateResult::Failed;

    std::string sumsText;
    if (!http_get_to_buffer_or_file(utf8_to_wide(sumUrl), &sumsText, nullptr)) return UpdateResult::Failed;

    // Parse expected 64-hex SHA256 for WinCompositorGuard.exe
    std::string expectedHash;
    std::istringstream iss(sumsText);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.find("WinCompositorGuard.exe") != std::string::npos && line.size() >= 64) {
            expectedHash = line.substr(0, 64);
            for (char& ch : expectedHash) ch = (char)std::tolower((unsigned char)ch);
            break;
        }
    }
    if (expectedHash.size() != 64) return UpdateResult::Failed;

    std::wstring selfExe = get_self_exe_path();
    std::wstring tmpExe = selfExe + L".update";
    if (!http_get_to_buffer_or_file(utf8_to_wide(exeUrl), nullptr, &tmpExe)) {
        DeleteFileW(tmpExe.c_str());
        return UpdateResult::Failed;
    }

    std::string actualHash = compute_file_sha256_hex(tmpExe);
    if (actualHash != expectedHash) {
        DeleteFileW(tmpExe.c_str());
        return UpdateResult::Failed;
    }

    // Atomic Windows self-replacement (renaming a running exe is supported by NTFS)
    std::wstring oldExe = selfExe + L".old";
    DeleteFileW(oldExe.c_str());
    if (!MoveFileExW(selfExe.c_str(), oldExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmpExe.c_str());
        return UpdateResult::Failed;
    }
    if (!MoveFileExW(tmpExe.c_str(), selfExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(oldExe.c_str(), selfExe.c_str(), MOVEFILE_REPLACE_EXISTING);
        DeleteFileW(tmpExe.c_str());
        return UpdateResult::Failed;
    }
    return UpdateResult::UpdatedRestarting;
}

// ---------------------------------------------------------------------------
// Crisp 2x2 Isolated-Core Dynamic Tray Icon (matches app.ico)
// ---------------------------------------------------------------------------

static HICON create_status_icon(COLORREF accentColor) {
    int S = GetSystemMetrics(SM_CXSMICON);
    if (S < 16) S = 16;
    if (S > 32) S = 32;

    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = S;
    bi.bV5Height = -S;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask  = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;

    void* bits = nullptr;
    HDC hdc = GetDC(nullptr);
    HBITMAP hColor = CreateDIBSection(hdc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, hdc);

    auto* px = static_cast<uint32_t*>(bits);
    std::memset(px, 0, (size_t)S * S * sizeof(uint32_t));

    auto argb = [](uint8_t a, uint8_t r, uint8_t g, uint8_t b) -> uint32_t {
        return ((uint32_t)a << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
    };

    const uint32_t colBg     = argb(0xFF, 14, 17, 23);
    const uint32_t colBorder = argb(0xFF, 48, 56, 68);
    const uint32_t colMuted  = argb(0xFF, 82, 92, 108);
    const uint32_t colAccent = argb(0xFF, GetRValue(accentColor), GetGValue(accentColor), GetBValue(accentColor));

    // Draw dark rounded plate (1px chamfered corners at 16px, 2px at 24-32px)
    int corner = (S >= 24) ? 2 : 1;
    for (int y = 0; y < S; ++y) {
        for (int x = 0; x < S; ++x) {
            bool cutCorner =
                (x + y < corner) ||
                ((S - 1 - x) + y < corner) ||
                (x + (S - 1 - y) < corner) ||
                ((S - 1 - x) + (S - 1 - y) < corner);
            if (cutCorner) continue;
            bool isBorder = (x == 0 || y == 0 || x == S - 1 || y == S - 1 ||
                             x + y == corner || (S - 1 - x) + y == corner ||
                             x + (S - 1 - y) == corner || (S - 1 - x) + (S - 1 - y) == corner);
            px[y * S + x] = isBorder ? colBorder : colBg;
        }
    }

    // 2x2 core squares (3 muted workload cores + bottom-right isolated core in status color)
    int pad  = std::max(2, (S * 15) / 100);
    int gap  = std::max(2, (S * 12) / 100);
    int cell = (S - 2 * pad - gap) / 2;
    auto fillRect = [&](int x0, int y0, int w, int h, uint32_t c) {
        for (int y = y0; y < y0 + h && y < S; ++y)
            for (int x = x0; x < x0 + w && x < S; ++x)
                px[y * S + x] = c;
    };
    fillRect(pad, pad, cell, cell, colMuted);
    fillRect(pad + cell + gap, pad, cell, cell, colMuted);
    fillRect(pad, pad + cell + gap, cell, cell, colMuted);
    fillRect(pad + cell + gap, pad + cell + gap, cell, cell, colAccent);

    // Zeroed monochrome mask bitmap (transparency controlled by 32-bit alpha channel)
    std::vector<uint8_t> maskBits(((S + 15) / 16) * 2 * S, 0);
    HBITMAP hMask = CreateBitmap(S, S, 1, 1, maskBits.data());
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmMask = hMask;
    ii.hbmColor = hColor;
    HICON hIcon = CreateIconIndirect(&ii);
    DeleteObject(hColor);
    DeleteObject(hMask);
    return hIcon;
}

// ---------------------------------------------------------------------------
// Console Rendering (for --monitor / --once / Tray "Open Live Dashboard")
// ---------------------------------------------------------------------------

static std::atomic<bool> g_stop{false};

static BOOL WINAPI ctrl_handler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_BREAK_EVENT) {
        g_stop.store(true);
        return TRUE;
    }
    return FALSE;
}

static void enable_vt_console() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) {
        SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
}

static void attach_or_alloc_console(bool allowAlloc) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD ftype = (hOut && hOut != INVALID_HANDLE_VALUE) ? GetFileType(hOut) : FILE_TYPE_UNKNOWN;
    if (ftype == FILE_TYPE_PIPE || ftype == FILE_TYPE_DISK) {
        return; // Output is already redirected to a pipe or file
    }
    if (!AttachConsole(ATTACH_PARENT_PROCESS) && allowAlloc) {
        AllocConsole();
    }
    FILE* dummy = nullptr;
    freopen_s(&dummy, "CONOUT$", "w", stdout);
    freopen_s(&dummy, "CONOUT$", "w", stderr);
    enable_vt_console();
}

static void print_dashboard(
    const GuardConfig& cfg,
    const CpuTopology& topo,
    bool elevated,
    bool dbgPriv,
    const CompositorStats& comp,
    const TickSummary& sum,
    const StabilityEngine& engine,
    bool clearScreen) {

    if (clearScreen) std::cout << "\x1b[2J\x1b[H";
    std::cout << "==============================================================================\n";
    std::cout << "  WinCompositorGuard v" << APP_VERSION_A << "  |  "
              << (cfg.monitorOnly ? "MONITOR-ONLY" : (cfg.paused ? "PAUSED" : "ACTIVE"))
              << "  |  " << (elevated ? "ADMIN (SeDebug=" : "NON-ADMIN (SeDebug=")
              << (dbgPriv ? "ON)" : "OFF)") << "\n";
    std::cout << "==============================================================================\n";
    std::cout << "  CPU Topology : " << topo.physicalCores << "P (" << topo.perfCores << " perf) / "
              << topo.logicalProcessors << "L" << (topo.isHybrid ? " [HYBRID]" : "")
              << "  |  DWM Core: 0x" << std::hex << topo.interactiveLaneMask
              << "  |  Workload: 0x" << topo.workloadLaneMask << std::dec << "\n";
    std::cout << "  System Load  : " << std::fixed << std::setprecision(1) << sum.totalCpuPct
              << "% total CPU  |  MPO Overlays: " << (comp.mpoSupported ? "ENABLED" : "DISABLED (DWM Full Composite)")
              << "  |  MMCSS Resp: " << read_mmcss_responsiveness() << "%\n";

    std::cout << "\n  [COMPOSITOR HEALTH]\n";
    if (comp.valid) {
        double refHz = (comp.displayModeHz > 30) ? static_cast<double>(comp.displayModeHz) : comp.vblankHz;
        const char* health = "HEALTHY";
        if (refHz > 30.0 && comp.dwmHz < refHz * 0.45) health = "CRITICAL STALL";
        else if (refHz > 30.0 && comp.dwmHz < refHz * 0.80) health = "DEGRADED";
        std::cout << "    DwmFlush()      : " << std::setprecision(2) << comp.dwmAvgMs << " ms ("
                  << std::setprecision(1) << comp.dwmHz << " Hz / " << comp.displayModeHz << " Hz mode)  p95="
                  << comp.dwmP95Ms << " ms  max=" << comp.dwmMaxMs << " ms  [" << health << "]\n";
        std::cout << "    WaitForVBlank() : " << std::setprecision(2) << comp.vblankAvgMs << " ms ("
                  << std::setprecision(1) << comp.vblankHz << " Hz)\n";
    } else {
        std::cout << "    DwmFlush()      : measuring...\n";
    }
    std::cout << "    dwm.exe (PID " << sum.dwmPid << ") : Total=" << std::setprecision(1) << sum.dwmCpuPct
              << "% core  |  Hot TID " << sum.dwmHotTid << "=" << sum.dwmHotTidCpuPct
              << "% core  |  Private=" << sum.dwmPrivMb << " MB\n";

    std::cout << "\n  [RUNAWAY PRIORITY >= 15 THREADS]\n";
    if (sum.hotRunaways.empty()) std::cout << "    (none)\n";
    else for (const auto& r : sum.hotRunaways) std::cout << "    ! " << r << "\n";

    std::cout << "\n  [ACTIVE PROTECTIONS]\n";
    std::cout << "    GPU Prio: " << engine.total_gpu_enforced()
              << "  |  Core-Isolated: " << engine.total_affinity_isolated()
              << "  |  Runaways Neutralized: " << engine.total_neutralized() << "\n";

    std::cout << "\n  [RECENT ACTIONS]\n";
    auto logs = engine.logs_copy();
    if (logs.empty()) {
        std::cout << "    " << (elevated ? "(standing by...)" : "(run as Administrator to apply WDDM GPU & affinity fixes)") << "\n";
    } else {
        for (const auto& e : logs) std::cout << "    [" << e.timestamp << "] " << e.message << "\n";
    }
    std::cout << "------------------------------------------------------------------------------\n";
    std::cout.flush();
}

// ---------------------------------------------------------------------------
// Tray Application Context
// ---------------------------------------------------------------------------

struct TrayContext {
    GuardConfig* cfg = nullptr;
    CpuTopology topo{};
    CompositorMonitor* compMon = nullptr;
    StabilityEngine* engine = nullptr;
    NOTIFYICONDATAW nid{};
    HICON iconGreen = nullptr;
    HICON iconYellow = nullptr;
    HICON iconRed = nullptr;
    HICON iconGray = nullptr;
    HWND hwnd = nullptr;
};

static TrayContext* g_tray = nullptr;
static UINT g_wmTaskbarCreated = 0;
static std::atomic<bool> g_restartAfterUpdate{false};

static bool register_tray_icon_with_retry() {
    if (!g_tray || !g_tray->hwnd) return false;
    for (int i = 0; i < 10; ++i) {
        if (Shell_NotifyIconW(NIM_ADD, &g_tray->nid)) return true;
        Sleep(400);
    }
    return false;
}

static void update_tray_icon_and_tip() {
    if (!g_tray || !g_tray->hwnd) return;
    auto comp = g_tray->compMon->snapshot();
    auto sum = g_tray->engine->last_summary();

    HICON icon = g_tray->iconGreen;
    const wchar_t* state = L"OK";
    if (g_tray->cfg->paused) {
        icon = g_tray->iconGray;
        state = L"PAUSED";
    } else if (comp.valid && comp.displayModeHz > 30) {
        double ratio = comp.dwmHz / static_cast<double>(comp.displayModeHz);
        if (ratio < 0.45) { icon = g_tray->iconRed; state = L"STALLED"; }
        else if (ratio < 0.80) { icon = g_tray->iconYellow; state = L"DEGRADED"; }
    }

    wchar_t tip[128]{};
    if (comp.valid) {
        std::swprintf(tip, 128, L"WinCompositorGuard v%ls | DWM %.0f/%u Hz [%ls]",
                      APP_VERSION_W, comp.dwmHz, comp.displayModeHz, state);
    } else {
        std::swprintf(tip, 128, L"WinCompositorGuard v%ls | Starting... [%ls]", APP_VERSION_W, state);
    }

    g_tray->nid.hIcon = icon;
    wcsncpy_s(g_tray->nid.szTip, tip, _TRUNCATE);
    if (!Shell_NotifyIconW(NIM_MODIFY, &g_tray->nid)) {
        Shell_NotifyIconW(NIM_ADD, &g_tray->nid);
    }
}

static LRESULT CALLBACK tray_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (g_wmTaskbarCreated != 0 && msg == g_wmTaskbarCreated) {
        if (g_tray) Shell_NotifyIconW(NIM_ADD, &g_tray->nid);
        return 0;
    }
    if (msg == WM_TRAYICON) {
        if (LOWORD(lParam) == WM_RBUTTONUP || LOWORD(lParam) == WM_CONTEXTMENU || LOWORD(lParam) == WM_LBUTTONDBLCLK) {
            if (LOWORD(lParam) == WM_LBUTTONDBLCLK) {
                std::wstring self = get_self_exe_path();
                ShellExecuteW(nullptr, L"open", self.c_str(), L"--monitor", nullptr, SW_SHOWNORMAL);
                return 0;
            }
            POINT pt{};
            GetCursorPos(&pt);
            HMENU menu = CreatePopupMenu();

            auto comp = g_tray->compMon->snapshot();
            wchar_t hdr[128]{};
            if (comp.valid) {
                std::swprintf(hdr, 128, L"DWM: %.1f / %u Hz (%.2f ms)",
                              comp.dwmHz, comp.displayModeHz, comp.dwmAvgMs);
            } else {
                std::swprintf(hdr, 128, L"WinCompositorGuard v%ls", APP_VERSION_W);
            }

            AppendMenuW(menu, MF_STRING | MF_DISABLED, ID_MENU_STATUS, hdr);
            AppendMenuW(menu, MF_STRING, ID_MENU_DASHBOARD, L"Live Monitor");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

            AppendMenuW(menu, MF_STRING, ID_MENU_HEAL_DWM_NOW, L"Restart DWM");
            AppendMenuW(menu, MF_STRING, ID_MENU_CHECK_UPDATE, L"Check for Updates");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

            bool autoStart = is_autostart_installed();
            AppendMenuW(menu, MF_STRING | (autoStart ? MF_CHECKED : 0), ID_MENU_AUTOSTART, L"Start with Windows");
            AppendMenuW(menu, MF_STRING | (g_tray->cfg->paused ? MF_CHECKED : 0), ID_MENU_PAUSE, L"Pause");
            AppendMenuW(menu, MF_STRING, ID_MENU_EXIT, L"Exit");

            SetForegroundWindow(hwnd);
            UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
            DestroyMenu(menu);

            switch (cmd) {
                case ID_MENU_DASHBOARD: {
                    std::wstring self = get_self_exe_path();
                    ShellExecuteW(nullptr, L"open", self.c_str(), L"--monitor", nullptr, SW_SHOWNORMAL);
                    break;
                }
                case ID_MENU_AUTOSTART: {
                    if (autoStart) uninstall_autostart_task();
                    else install_autostart_task(get_self_exe_path());
                    break;
                }
                case ID_MENU_HEAL_DWM_NOW: {
                    uint32_t dwmPid = g_tray->engine->last_summary().dwmPid;
                    g_tray->engine->restart_dwm_cleanly(dwmPid);
                    break;
                }
                case ID_MENU_CHECK_UPDATE: {
                    std::string tag;
                    auto res = check_and_apply_self_update(&tag);
                    if (res == UpdateResult::UpdatedRestarting) {
                        g_restartAfterUpdate.store(true);
                        g_stop.store(true);
                        PostQuitMessage(0);
                    } else if (res == UpdateResult::UpToDate) {
                        std::wstring msgText = L"Already on the latest version (v" + std::wstring(APP_VERSION_W) + L").";
                        MessageBoxW(nullptr, msgText.c_str(), APP_NAME, MB_OK | MB_ICONINFORMATION);
                    } else {
                        MessageBoxW(nullptr, L"Could not check for updates right now.", APP_NAME, MB_OK | MB_ICONWARNING);
                    }
                    break;
                }
                case ID_MENU_PAUSE:
                    g_tray->cfg->paused = !g_tray->cfg->paused;
                    if (g_tray->cfg->paused) g_tray->engine->reset_all_affinities_on_exit();
                    update_tray_icon_and_tip();
                    break;
                case ID_MENU_EXIT:
                    g_stop.store(true);
                    PostQuitMessage(0);
                    break;
                default:
                    break;
            }
        }
        return 0;
    }
    if (msg == WM_TIMER && wParam == 1) {
        update_tray_icon_and_tip();
        return 0;
    }
    if (msg == WM_CLOSE) {
        g_stop.store(true);
        DestroyWindow(hwnd);
        return 0;
    }
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void print_help() {
    std::cout
        << "WinCompositorGuard v" << APP_VERSION_A << " - Windows 10/11 Compositor & Input Stability Guard\n\n"
        << "Usage: WinCompositorGuard.exe [options]\n\n"
        << "Modes:\n"
        << "  (default / --tray)   Run silently in the System Tray (auto-elevates via UAC)\n"
        << "  --silent             Run completely hidden (no tray icon, no console)\n"
        << "  --monitor            Open live read-only telemetry console (works alongside daemon)\n"
        << "  --once               Print one live diagnostic snapshot and exit\n\n"
        << "One-Click Setup:\n"
        << "  --install            Copy to %LOCALAPPDATA%, register zero-UAC logon task, fix MMCSS, and start\n"
        << "  --uninstall          Stop daemon and remove Windows logon task\n"
        << "  --heal-dwm           Perform clean dwm.exe restart (~300ms) and exit\n"
        << "  --no-auto-heal       Disable automatic DWM stall restart\n"
        << "  --no-core-iso        Disable dedicated interactive core isolation\n"
        << "  --help               Show this help\n";
}

// ---------------------------------------------------------------------------
// Entry Point (Windows GUI Subsystem: zero console flash!)
// ---------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    GuardConfig cfg{};
    load_config_file(cfg);

    bool silentMode = false;
    bool onceMode = false;
    bool installMode = false;
    bool uninstallMode = false;
    bool healNowMode = false;
    bool helpMode = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = to_lower(argv[i]);
        if (a == L"--monitor") cfg.monitorOnly = true;
        else if (a == L"--once") { cfg.monitorOnly = true; onceMode = true; }
        else if (a == L"--silent" || a == L"--daemon") silentMode = true;
        else if (a == L"--tray") silentMode = false;
        else if (a == L"--install") installMode = true;
        else if (a == L"--uninstall") uninstallMode = true;
        else if (a == L"--heal-dwm" || a == L"--heal-dwm-now") healNowMode = true;
        else if (a == L"--auto-heal-dwm") cfg.autoHealDwm = true;
        else if (a == L"--no-auto-heal") cfg.autoHealDwm = false;
        else if (a == L"--no-core-iso") cfg.isolateInteractiveCore = false;
        else if (a == L"--help" || a == L"-h" || a == L"/?") helpMode = true;
    }

    if (helpMode) {
        attach_or_alloc_console(true);
        print_help();
        if (argv) LocalFree(argv);
        return 0;
    }

    bool elevated = is_running_elevated();

    // Auto-elevate for active/install/uninstall/heal modes when launched non-elevated
    if (!cfg.monitorOnly && !elevated) {
        std::wstring args;
        for (int i = 1; i < argc; ++i) {
            if (!args.empty()) args += L" ";
            args += L"\"";
            args += argv[i];
            args += L"\"";
        }
        std::wstring self = get_self_exe_path();
        HINSTANCE res = ShellExecuteW(nullptr, L"runas", self.c_str(), args.c_str(), nullptr, SW_SHOWNORMAL);
        if (argv) LocalFree(argv);
        return ((INT_PTR)res > 32) ? 0 : 1;
    }

    if (argv) LocalFree(argv);

    if (uninstallMode) {
        uninstall_autostart_task();
        stop_other_instances_gracefully();
        attach_or_alloc_console(false);
        std::cout << "WinCompositorGuard startup task removed and daemon stopped.\n";
        return 0;
    }

    if (installMode) {
        std::wstring installedExe;
        bool okTask = install_autostart_task(get_self_exe_path(), &installedExe);
        if (read_mmcss_responsiveness() == 0) {
            fix_mmcss_responsiveness();
        }
        if (okTask) {
            // Start via Task Scheduler first so the daemon runs completely outside the
            // installer's job/process tree (prevents PowerShell Start-Process -Wait from hanging).
            if (run_hidden_command(L"schtasks.exe /Run /TN \"WinCompositorGuard\"") != 0) {
                launch_detached(installedExe, L"--tray");
            }
            return 0;
        }
        return 1;
    }

    // Clean up any .old binary left over from a previous self-update
    DeleteFileW((get_self_exe_path() + L".old").c_str());
    // Automatically fix MMCSS SystemResponsiveness = 0 -> 10 when running elevated
    if (elevated && !cfg.monitorOnly && read_mmcss_responsiveness() == 0) {
        fix_mmcss_responsiveness();
    }

    bool dbgPriv = enable_privilege(L"SeDebugPrivilege");
    enable_privilege(L"SeIncreaseBasePriorityPrivilege");

    CpuTopology topo = detect_cpu_topology();
    NtScanner scanner;
    StabilityEngine engine(cfg, topo, elevated);

    if (healNowMode) {
        auto snap = scanner.snapshot();
        for (const auto& [pid, p] : snap) {
            if (p.lowerName == L"dwm.exe") {
                bool ok = engine.restart_dwm_cleanly(pid);
                return ok ? 0 : 1;
            }
        }
        return 1;
    }

    // Console monitor mode (--monitor or --once)
    if (cfg.monitorOnly) {
        attach_or_alloc_console(!onceMode);
        SetConsoleCtrlHandler(ctrl_handler, TRUE);
        CompositorMonitor compMon;
        compMon.start(/*lowOverhead=*/false);

        auto prevSnap = scanner.snapshot();
        double prevTime = qpc_now_ms();
        while (!g_stop.load()) {
            Sleep(onceMode ? 1200 : cfg.pollIntervalMs);
            auto curSnap = scanner.snapshot();
            double curTime = qpc_now_ms();
            double dtSec = (curTime - prevTime) / 1000.0;
            auto comp = compMon.snapshot();
            auto sum = engine.step(prevSnap, curSnap, dtSec, comp);
            print_dashboard(cfg, topo, elevated, dbgPriv, comp, sum, engine, /*clearScreen=*/!onceMode);
            prevSnap = std::move(curSnap);
            prevTime = curTime;
            if (onceMode) break;
        }
        compMon.stop();
        return 0;
    }

    // Enforce single active daemon instance
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, MUTEX_NAME);
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        return 0;
    }

    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);

    CompositorMonitor compMon;
    compMon.start(/*lowOverhead=*/true);

    // Background enforcement worker thread
    std::thread guardThread([&]() {
        auto prevSnap = scanner.snapshot();
        double prevTime = qpc_now_ms();
        while (!g_stop.load()) {
            Sleep(cfg.pollIntervalMs);
            if (g_stop.load()) break;
            auto curSnap = scanner.snapshot();
            double curTime = qpc_now_ms();
            double dtSec = (curTime - prevTime) / 1000.0;
            auto comp = compMon.snapshot();
            engine.step(prevSnap, curSnap, dtSec, comp);
            prevSnap = std::move(curSnap);
            prevTime = curTime;
        }
    });

    // Background auto-updater thread (checks 25s after boot, then every 6 hours)
    std::thread updaterThread([&]() {
        auto sleepInterruptible = [](int totalSec) {
            for (int i = 0; i < totalSec && !g_stop.load(); ++i) Sleep(1000);
        };
        sleepInterruptible(25);
        while (!g_stop.load()) {
            if (cfg.autoUpdate && !cfg.monitorOnly) {
                if (check_and_apply_self_update() == UpdateResult::UpdatedRestarting) {
                    g_restartAfterUpdate.store(true);
                    g_stop.store(true);
                    if (g_tray && g_tray->hwnd) PostMessageW(g_tray->hwnd, WM_CLOSE, 0, 0);
                    break;
                }
            }
            sleepInterruptible(6 * 3600);
        }
    });

    if (silentMode) {
        while (!g_stop.load()) Sleep(500);
    } else {
        // Hidden top-level window (NOT HWND_MESSAGE) so we receive TaskbarCreated broadcasts!
        g_wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = tray_wnd_proc;
        wc.hInstance = hInst;
        wc.lpszClassName = TRAY_WND_CLASS;
        RegisterClassExW(&wc);

        HWND hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, APP_NAME, WS_POPUP,
                                    0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);

        TrayContext ctx{};
        ctx.cfg = &cfg;
        ctx.topo = topo;
        ctx.compMon = &compMon;
        ctx.engine = &engine;
        ctx.hwnd = hwnd;
        ctx.iconGreen  = create_status_icon(RGB(46, 204, 113));
        ctx.iconYellow = create_status_icon(RGB(241, 196, 15));
        ctx.iconRed    = create_status_icon(RGB(231, 76, 60));
        ctx.iconGray   = create_status_icon(RGB(127, 140, 141));
        g_tray = &ctx;

        ctx.nid.cbSize = sizeof(ctx.nid);
        ctx.nid.hWnd = hwnd;
        ctx.nid.uID = ID_TRAY_ICON;
        ctx.nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        ctx.nid.uCallbackMessage = WM_TRAYICON;
        ctx.nid.hIcon = ctx.iconGreen;
        wcsncpy_s(ctx.nid.szTip, L"WinCompositorGuard | Initializing...", _TRUNCATE);
        register_tray_icon_with_retry();

        SetTimer(hwnd, 1, 2000, nullptr);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        KillTimer(hwnd, 1);
        Shell_NotifyIconW(NIM_DELETE, &ctx.nid);
        DestroyIcon(ctx.iconGreen);
        DestroyIcon(ctx.iconYellow);
        DestroyIcon(ctx.iconRed);
        DestroyIcon(ctx.iconGray);
        if (IsWindow(hwnd)) DestroyWindow(hwnd);
        g_tray = nullptr;
    }

    g_stop.store(true);
    if (guardThread.joinable()) guardThread.join();
    if (updaterThread.joinable()) updaterThread.join();
    compMon.stop();
    bool relaunch = g_restartAfterUpdate.load();
    if (!relaunch) {
        engine.reset_all_affinities_on_exit();
    }
    if (hMutex) CloseHandle(hMutex);
    if (relaunch) {
        launch_detached(get_self_exe_path(), silentMode ? L"--silent" : L"--tray");
    }
    return 0;
}
