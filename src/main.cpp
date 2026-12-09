#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>
#include <winternl.h>
#include <dwmapi.h>
#include <dxgi.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// ---------------------------------------------------------------------------
// WinCompositorGuard v1.1.5
// Standalone, zero-dependency Windows 10/11 compositor & input stability daemon.
//   - Single executable: System Tray UI + headless daemon + CLI inspector + installer
//   - Dynamic hybrid/homogeneous & Dual-CCD X3D CPU topology detection (Intel P/E + AMD Ryzen)
//   - Automatic heavy workload isolation off the reserved interactive physical core
//   - Multi-monitor & multi-adapter DWM/DXGI compositor telemetry
//   - WDDM kernel GPU priority enforcement (D3DKMTSetProcessSchedulingPriorityClass)
//   - Surgical runaway Priority >= 15 thread neutralizer
//   - Shell & global WH_KEYBOARD_LL/WH_MOUSE_LL anti-demotion protection
//   - Session-local automatic DWM leak/collapse recovery
//   - Zero DLL injection, zero kernel drivers, anti-cheat safe
// ---------------------------------------------------------------------------

inline constexpr const wchar_t* APP_NAME         = L"WinCompositorGuard";
inline constexpr const wchar_t* APP_VERSION_W    = L"1.1.5";
inline constexpr const char*    APP_VERSION_A    = "1.1.5";
inline constexpr const wchar_t* TASK_NAME        = L"WinCompositorGuard";
inline constexpr const wchar_t* MUTEX_NAME       = L"Global\\WinCompositorGuard_SingleInstance_v1";

using UniqueHandle = std::unique_ptr<void, decltype(&CloseHandle)>;

// Tray & menu IDs
constexpr UINT WM_TRAYICON              = WM_APP + 1;
constexpr UINT WM_WCG_SHOW_HEAL_TOAST   = WM_APP + 2;
constexpr UINT WM_WCG_CANCEL_HEAL_TOAST = WM_APP + 3;
constexpr UINT ID_TRAY_ICON             = 1001;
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
constexpr UINT ID_MENU_RELOAD_CONFIG   = 2014;

inline constexpr const wchar_t* GITHUB_REPO_W   = L"LoreanXavier/WinCompositorGuard";
inline constexpr const wchar_t* TRAY_WND_CLASS  = L"WinCompositorGuardTrayWnd";
inline constexpr const wchar_t* TOAST_WND_CLASS = L"WinCompositorGuardHealToast";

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

static std::wstring get_install_dir() {
    wchar_t path[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\WinCompositorGuard";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return get_appdata_dir();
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

// ---------------------------------------------------------------------------
// Universal CPU Topology Discovery (Intel P/E/LP-E Hybrid + AMD Dual-CCD X3D)
// ---------------------------------------------------------------------------

struct CpuTopology {
    int physicalCores = 0;
    int perfCores = 0;
    int effCores = 0;
    int logicalProcessors = 0;
    int ccdCount = 1;
    uint32_t interactiveL3Mb = 0;
    uint32_t vcacheL3Mb = 0;
    bool isHybrid = false;
    bool usingECore = false;
    bool isAsymmetricX3d = false;
    bool multiGroup = false;
    bool customOverride = false;
    DWORD_PTR fullMask = 0;
    DWORD_PTR interactiveLaneMask = 0; // Reserved physical core for DWM + input
    DWORD_PTR workloadLaneMask = 0;    // Remaining cores for games/apps/compilers
};

static void apply_topology_override(CpuTopology& topo, DWORD_PTR customMask) {
    if (customMask == 0 || topo.multiGroup || topo.fullMask == 0) return;
    DWORD_PTR eff = customMask & topo.fullMask;
    DWORD_PTR rest = topo.fullMask & ~eff;
    if (eff != 0 && rest != 0) {
        topo.interactiveLaneMask = eff;
        topo.workloadLaneMask = rest;
        topo.customOverride = true;
    }
}

struct RawCoreEntry {
    DWORD_PTR mask = 0;
    BYTE effClass = 0;
};

struct RawL3Domain {
    DWORD_PTR mask = 0;
    DWORD sizeBytes = 0;
};

static CpuTopology build_cpu_topology(
    const std::vector<RawCoreEntry>& cores,
    const std::vector<RawL3Domain>& l3Domains,
    bool preferECore,
    bool multiGroup,
    int totalPhysicalOverride = 0,
    int totalLogicalOverride = 0) {

    CpuTopology topo{};
    topo.multiGroup = multiGroup;
    if (cores.empty()) return topo;

    BYTE maxEff = 0;
    BYTE minEff = 255;
    for (const auto& c : cores) {
        topo.fullMask |= c.mask;
        if (c.effClass > maxEff) maxEff = c.effClass;
        if (c.effClass < minEff) minEff = c.effClass;
    }

    topo.physicalCores = (totalPhysicalOverride > 0) ? totalPhysicalOverride : (int)cores.size();
    topo.isHybrid = (maxEff != minEff);
    if (totalLogicalOverride > 0) {
        topo.logicalProcessors = totalLogicalOverride;
    } else {
        for (int i = 0; i < 64; ++i) {
            if ((topo.fullMask >> i) & 1ULL) topo.logicalProcessors++;
        }
    }

    std::vector<DWORD_PTR> perfMasks;
    std::vector<DWORD_PTR> bestEffMasks; // Highest non-P tier (avoids weak SoC LP-E cores on 3-tier Core Ultra)
    BYTE bestEffClass = 0;
    bool hasEff = false;
    for (const auto& c : cores) {
        if (topo.isHybrid && c.effClass < maxEff) {
            topo.effCores++;
            if (!hasEff || c.effClass > bestEffClass) {
                bestEffClass = c.effClass;
                hasEff = true;
            }
        }
    }
    for (const auto& c : cores) {
        if (!topo.isHybrid || c.effClass == maxEff) {
            perfMasks.push_back(c.mask);
        } else if (hasEff && c.effClass == bestEffClass) {
            bestEffMasks.push_back(c.mask);
        }
    }
    topo.perfCores = (int)perfMasks.size();

    // Never confine processes to Group 0 on >64-thread multi-group systems (Threadripper/EPYC),
    // because SetProcessAffinityMask would restrict multi-group apps to a single processor group.
    if (topo.multiGroup || topo.physicalCores < 4 || perfMasks.empty()) {
        topo.interactiveLaneMask = topo.fullMask;
        topo.workloadLaneMask = topo.fullMask;
        return topo;
    }

    // Opt-in for hybrid CPUs (e.g. 6P+8E or 60-144Hz) so games keep all P-cores
    if (topo.isHybrid && preferECore && !bestEffMasks.empty()) {
        topo.interactiveLaneMask = bestEffMasks.back();
        topo.usingECore = true;
        topo.workloadLaneMask = topo.fullMask & ~topo.interactiveLaneMask;
        return topo;
    }

    // Map performance cores to their L3 cache domains (CCDs).
    // Filtering strictly to perfMasks prevents hybrid Zen 5 + Zen 5c chips (e.g. Strix Point,
    // 16MB vs 8MB L3) from being misclassified as dual-CCD X3D.
    struct PerfDomain {
        DWORD_PTR l3Mask = 0;
        DWORD sizeBytes = 0;
        std::vector<DWORD_PTR> coreMasks;
    };
    std::vector<PerfDomain> perfDomains;
    for (const auto& d : l3Domains) {
        if (d.mask == 0 || d.sizeBytes == 0) continue;
        PerfDomain pd{d.mask, d.sizeBytes, {}};
        for (DWORD_PTR cm : perfMasks) {
            if ((cm & d.mask) != 0) pd.coreMasks.push_back(cm);
        }
        if (!pd.coreMasks.empty()) {
            perfDomains.push_back(std::move(pd));
        }
    }

    if (perfDomains.size() >= 2) {
        topo.ccdCount = (int)perfDomains.size();
        DWORD minL3 = perfDomains[0].sizeBytes;
        DWORD maxL3 = perfDomains[0].sizeBytes;
        for (const auto& pd : perfDomains) {
            if (pd.sizeBytes < minL3) minL3 = pd.sizeBytes;
            if (pd.sizeBytes > maxL3) maxL3 = pd.sizeBytes;
        }

        if (maxL3 > minL3) {
            // Dual-CCD Ryzen X3D (e.g. 7900X3D/7950X3D/9900X3D/9950X3D):
            // Pin DWM to the last core of the non-X3D frequency CCD (smaller L3, e.g. 32MB vs 96MB)
            // so 100% of V-Cache cores stay untouched for games AND DWM gets higher boost clocks.
            topo.isAsymmetricX3d = true;
            topo.interactiveL3Mb = minL3 / (1024 * 1024);
            topo.vcacheL3Mb = maxL3 / (1024 * 1024);
            for (auto it = perfDomains.rbegin(); it != perfDomains.rend(); ++it) {
                if (it->sizeBytes == minL3) {
                    topo.interactiveLaneMask = it->coreMasks.back();
                    break;
                }
            }
        } else {
            // Symmetric multi-CCD (e.g. 7950X/9950X/5950X):
            // Pick the last core of the secondary CCD (CCD1) to keep primary CPPC-preferred CCD0 intact.
            topo.interactiveL3Mb = maxL3 / (1024 * 1024);
            topo.interactiveLaneMask = perfDomains.back().coreMasks.back();
        }
    } else {
        topo.ccdCount = 1;
        if (perfDomains.size() == 1) {
            topo.interactiveL3Mb = perfDomains[0].sizeBytes / (1024 * 1024);
        }
        topo.interactiveLaneMask = perfMasks.back();
    }

    if (topo.interactiveLaneMask == 0) {
        topo.interactiveLaneMask = perfMasks.back();
    }
    topo.workloadLaneMask = topo.fullMask & ~topo.interactiveLaneMask;
    return topo;
}

static CpuTopology detect_cpu_topology(bool preferECore) {
    bool multiGroup = (GetActiveProcessorGroupCount() > 1);

    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    std::vector<uint8_t> buf(len);
    if (len > 0 && GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
            &len)) {
        std::vector<RawCoreEntry> group0Cores;
        int totalPhys = 0;
        int totalLog = 0;

        size_t off = 0;
        while (off < len) {
            auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
            if (info->Relationship == RelationProcessorCore && info->Processor.GroupCount > 0) {
                totalPhys++;
                for (WORD g = 0; g < info->Processor.GroupCount; ++g) {
                    DWORD_PTR m = info->Processor.GroupMask[g].Mask;
                    for (int b = 0; b < 64; ++b) {
                        if ((m >> b) & 1ULL) totalLog++;
                    }
                    if (info->Processor.GroupMask[g].Group == 0 && m != 0) {
                        group0Cores.push_back({m, info->Processor.EfficiencyClass});
                    }
                }
            }
            off += info->Size;
        }

        // Query L3 cache domains via RelationCache (detects Dual-CCD X3D 32MB vs 96MB L3)
        std::vector<RawL3Domain> l3Domains;
        DWORD cacheLen = 0;
        GetLogicalProcessorInformationEx(RelationCache, nullptr, &cacheLen);
        std::vector<uint8_t> cacheBuf(cacheLen);
        if (cacheLen > 0 && GetLogicalProcessorInformationEx(
                RelationCache,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(cacheBuf.data()),
                &cacheLen)) {
            size_t coff = 0;
            while (coff < cacheLen) {
                auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(cacheBuf.data() + coff);
                if (info->Relationship == RelationCache && info->Cache.Level == 3 && info->Cache.CacheSize > 0) {
                    const GROUP_AFFINITY* masks = &info->Cache.GroupMask;
                    WORD gCount = (info->Cache.GroupCount > 0) ? info->Cache.GroupCount : 1;
                    for (WORD g = 0; g < gCount; ++g) {
                        if (masks[g].Group == 0 && masks[g].Mask != 0) {
                            bool exists = false;
                            for (const auto& d : l3Domains) {
                                if (d.mask == masks[g].Mask) { exists = true; break; }
                            }
                            if (!exists) {
                                l3Domains.push_back({masks[g].Mask, info->Cache.CacheSize});
                            }
                        }
                    }
                }
                coff += info->Size;
            }
        }

        return build_cpu_topology(group0Cores, l3Domains, preferECore, multiGroup, totalPhys, totalLog);
    }

    CpuTopology topo{};
    topo.multiGroup = multiGroup;
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    topo.logicalProcessors = (int)si.dwNumberOfProcessors;
    topo.physicalCores = std::max(1, topo.logicalProcessors / 2);
    topo.perfCores = topo.physicalCores;
    topo.fullMask = (topo.logicalProcessors >= 64) ? ~DWORD_PTR(0) : ((DWORD_PTR(1) << topo.logicalProcessors) - 1);
    topo.interactiveLaneMask = topo.fullMask;
    topo.workloadLaneMask = topo.fullMask;
    return topo;
}

// ---------------------------------------------------------------------------
// Configuration (config.ini in %LOCALAPPDATA%\WinCompositorGuard)
// ---------------------------------------------------------------------------

static std::atomic<bool> g_stop{false};

enum class AutoHealMode { Countdown, Notify, Immediate, Off };

struct GuardConfig {
    bool monitorOnly = false;
    std::atomic<bool> paused{false};
    bool autoHealDwm = true;
    AutoHealMode autoHealMode = AutoHealMode::Countdown;
    int autoHealCountdownSec = 10;
    bool isolateInteractiveCore = true;
    bool preferECore = false;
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
    double dwmHealCpuThreshold = 60.0;
    double dwmHealHzRatio = 0.45;
    double dwmHealSeconds = 12.0;
    double dwmDegradedCpuThreshold = 35.0;
    double dwmDegradedHzRatio = 0.78;
    double dwmDegradedSeconds = 15.0;
    double dwmHealCooldownSec = 60.0;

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

    // Background compilers / build tools automatically throttled to IDLE + EcoQoS (editable in config.ini)
    std::unordered_set<std::wstring> compilerThrottleProcs = {
        L"rustc.exe", L"cargo.exe", L"cargo-clippy.exe", L"build-script-main.exe",
        L"build-script-build.exe", L"rust-analyzer-proc-macro-srv.exe",
        L"cl.exe", L"link.exe", L"lld.exe", L"lld-link.exe",
        L"gcc.exe", L"g++.exe", L"clang.exe", L"clang++.exe",
        L"msbuild.exe", L"ninja.exe"
    };

    // Background compute/transcode apps capped to BELOW_NORMAL WDDM GPU priority when unfocused (editable in config.ini)
    std::unordered_set<std::wstring> lowGpuPrioProcs = {
        L"python.exe", L"pythonw.exe", L"ollama.exe", L"llama-server.exe",
        L"ffmpeg.exe", L"handbrakecli.exe"
    };

    // Core Windows shell processes + optional user global-hook apps protected from Idle demotion
    std::unordered_set<std::wstring> hookProtectedProcs = {
        L"sihost.exe", L"explorer.exe", L"textinputhost.exe",
        L"shellexperiencehost.exe", L"ctfmon.exe"
    };

    // User-defined exclusions (never touch affinity or priority)
    std::unordered_set<std::wstring> excludedProcs;

    // Optional manual DWM core mask override (0 = automatic topology detection)
    DWORD_PTR customDwmCoreMask = 0;

    // Processes that automatically pause core isolation while running (e.g. blender.exe, cinebench.exe)
    std::unordered_set<std::wstring> autoPauseProcs;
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

static void ensure_core_shell_hook_protection(std::unordered_set<std::wstring>& dst) {
    dst.insert(L"sihost.exe");
    dst.insert(L"explorer.exe");
    dst.insert(L"textinputhost.exe");
    dst.insert(L"shellexperiencehost.exe");
    dst.insert(L"ctfmon.exe");
}

static void write_default_config_if_missing(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return;
    std::ofstream f{std::filesystem::path(path)};
    if (!f) return;
    f << "# WinCompositorGuard configuration\n"
      << "# Click 'Reload Config' in the tray menu (or restart) after editing.\n\n"
      << "isolate_interactive_core = 1\n"
      << "prefer_e_core = 0\n"
      << "# Set to 'auto' or a hex CPU mask (e.g. 0xC000) to override DWM core selection\n"
      << "dwm_core_mask = auto\n"
      << "auto_heal_dwm = 1\n"
      << "# auto_heal_mode: countdown (10s toast before heal), notify (toast only), immediate (silent), off\n"
      << "auto_heal_mode = countdown\n"
      << "auto_heal_countdown_seconds = 10\n"
      << "dwm_heal_seconds = 12\n"
      << "neutralize_runaway_prio15 = 1\n"
      << "enforce_gpu_priorities = 1\n"
      << "protect_shell_and_hooks = 1\n"
      << "throttle_compilers = 1\n"
      << "auto_isolate_cpu_pct = 12\n"
      << "auto_isolate_private_mb = 512\n"
      << "runaway_thread_cpu_pct = 65\n\n"
      << "# Comma-separated process names to never modify (e.g. obs64.exe,ableton.exe)\n"
      << "excluded_processes =\n"
      << "# Automatically pause core isolation while any of these run (e.g. blender.exe,cinebench.exe)\n"
      << "auto_pause_processes =\n"
      << "# Editable list of background compilers throttled to IDLE + EcoQoS\n"
      << "compiler_processes = rustc.exe,cargo.exe,cargo-clippy.exe,build-script-main.exe,build-script-build.exe,rust-analyzer-proc-macro-srv.exe,cl.exe,link.exe,lld.exe,lld-link.exe,gcc.exe,g++.exe,clang.exe,clang++.exe,msbuild.exe,ninja.exe\n"
      << "# Editable list of unfocused compute/transcode apps capped to BELOW_NORMAL WDDM GPU priority\n"
      << "low_gpu_processes = python.exe,pythonw.exe,ollama.exe,llama-server.exe,ffmpeg.exe,handbrakecli.exe\n"
      << "# Extra user apps with global keyboard/mouse hooks to protect from Idle demotion (e.g. discord.exe,autohotkey64.exe)\n"
      << "hook_protected_processes =\n";
}

static void load_config_file(GuardConfig& cfg, const std::wstring& customPath = {}) {
    std::wstring path = customPath.empty() ? get_config_path() : customPath;
    write_default_config_if_missing(path);
    std::ifstream f{std::filesystem::path(path)};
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
            else if (key == L"prefer_e_core") cfg.preferECore = asBool();
            else if (key == L"dwm_core_mask") {
                std::wstring lv = to_lower(val);
                if (lv.empty() || lv == L"auto" || lv == L"0") {
                    cfg.customDwmCoreMask = 0;
                } else {
                    size_t parsed = 0;
                    unsigned long long mask = std::stoull(val, &parsed, 0);
                    if (parsed == val.size() && mask != 0) {
                        cfg.customDwmCoreMask = static_cast<DWORD_PTR>(mask);
                    }
                }
            }
            else if (key == L"auto_heal_dwm") cfg.autoHealDwm = asBool();
            else if (key == L"auto_heal_mode") {
                std::wstring lv = to_lower(val);
                if (lv == L"countdown") cfg.autoHealMode = AutoHealMode::Countdown;
                else if (lv == L"notify") cfg.autoHealMode = AutoHealMode::Notify;
                else if (lv == L"immediate" || lv == L"silent") cfg.autoHealMode = AutoHealMode::Immediate;
                else if (lv == L"off" || lv == L"0" || lv == L"false") {
                    cfg.autoHealMode = AutoHealMode::Off;
                    cfg.autoHealDwm = false;
                }
            }
            else if (key == L"auto_heal_countdown_seconds") {
                size_t parsed = 0;
                int secs = std::stoi(val, &parsed);
                if (parsed == val.size()) {
                    cfg.autoHealCountdownSec = std::clamp(secs, 3, 60);
                }
            }
            else if (key == L"dwm_heal_seconds") {
                size_t parsed = 0;
                double seconds = std::stod(val, &parsed);
                if (parsed == val.size() && std::isfinite(seconds) && seconds > 0) {
                    cfg.dwmHealSeconds = seconds;
                }
            }
            else if (key == L"neutralize_runaway_prio15") cfg.neutralizeRunawayPrio15 = asBool();
            else if (key == L"enforce_gpu_priorities") cfg.enforceGpuPriorities = asBool();
            else if (key == L"protect_shell_and_hooks") cfg.protectShellAndHooks = asBool();
            else if (key == L"throttle_compilers") cfg.throttleCompilers = asBool();
            else if (key == L"auto_isolate_cpu_pct") cfg.autoIsolateCpuPct = std::stod(val);
            else if (key == L"auto_isolate_private_mb") cfg.autoIsolatePrivMb = std::stod(val);
            else if (key == L"runaway_thread_cpu_pct") cfg.runawayThreadCpuPct = std::stod(val);
            else if (key == L"excluded_processes") {
                cfg.excludedProcs.clear();
                parse_csv_into(val, cfg.excludedProcs);
            }
            else if (key == L"auto_pause_processes") {
                cfg.autoPauseProcs.clear();
                parse_csv_into(val, cfg.autoPauseProcs);
            }
            else if (key == L"compiler_processes") {
                cfg.compilerThrottleProcs.clear();
                parse_csv_into(val, cfg.compilerThrottleProcs);
            }
            else if (key == L"low_gpu_processes") {
                cfg.lowGpuPrioProcs.clear();
                parse_csv_into(val, cfg.lowGpuPrioProcs);
            }
            else if (key == L"hook_protected_processes") {
                cfg.hookProtectedProcs.clear();
                ensure_core_shell_hook_protection(cfg.hookProtectedProcs);
                parse_csv_into(val, cfg.hookProtectedProcs);
            }
            // Legacy additive keys kept for backwards compatibility with v1.0.x config.ini
            else if (key == L"extra_low_gpu_processes") parse_csv_into(val, cfg.lowGpuPrioProcs);
            else if (key == L"extra_hook_protected") parse_csv_into(val, cfg.hookProtectedProcs);
        } catch (...) {}
    }
}

// ---------------------------------------------------------------------------
// Scheduled Task (Native COM ITaskService) & MMCSS Helpers
// ---------------------------------------------------------------------------

struct ScopedCom {
    bool initialized = false;
    ScopedCom() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        initialized = (hr == S_OK || hr == S_FALSE);
    }
    ~ScopedCom() {
        if (initialized) CoUninitialize();
    }
};

struct ScopedBstr {
    BSTR value = nullptr;
    explicit ScopedBstr(const wchar_t* s) : value(s ? SysAllocString(s) : nullptr) {}
    explicit ScopedBstr(const std::wstring& s) : value(SysAllocStringLen(s.c_str(), static_cast<UINT>(s.size()))) {}
    ~ScopedBstr() { if (value) SysFreeString(value); }
    ScopedBstr(const ScopedBstr&) = delete;
    ScopedBstr& operator=(const ScopedBstr&) = delete;
};

static bool open_root_task_folder(ITaskService** outService, ITaskFolder** outFolder) {
    *outService = nullptr;
    *outFolder = nullptr;
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                IID_ITaskService, reinterpret_cast<void**>(&svc))) || !svc) {
        return false;
    }
    VARIANT empty{};
    VariantInit(&empty);
    if (FAILED(svc->Connect(empty, empty, empty, empty))) {
        svc->Release();
        return false;
    }
    ITaskFolder* folder = nullptr;
    ScopedBstr rootPath(L"\\");
    if (!rootPath.value || FAILED(svc->GetFolder(rootPath.value, &folder)) || !folder) {
        svc->Release();
        return false;
    }
    *outService = svc;
    *outFolder = folder;
    return true;
}

static bool is_autostart_installed() {
    ScopedCom com;
    ITaskService* svc = nullptr;
    ITaskFolder* folder = nullptr;
    if (!open_root_task_folder(&svc, &folder)) return false;
    IRegisteredTask* task = nullptr;
    ScopedBstr name(TASK_NAME);
    bool exists = (name.value && SUCCEEDED(folder->GetTask(name.value, &task)) && task != nullptr);
    if (task) task->Release();
    folder->Release();
    svc->Release();
    return exists;
}

static bool run_autostart_task() {
    ScopedCom com;
    ITaskService* svc = nullptr;
    ITaskFolder* folder = nullptr;
    if (!open_root_task_folder(&svc, &folder)) return false;
    IRegisteredTask* task = nullptr;
    ScopedBstr name(TASK_NAME);
    bool ok = false;
    if (name.value && SUCCEEDED(folder->GetTask(name.value, &task)) && task) {
        VARIANT empty{};
        VariantInit(&empty);
        IRunningTask* running = nullptr;
        if (SUCCEEDED(task->Run(empty, &running))) {
            ok = true;
            if (running) running->Release();
        }
        task->Release();
    }
    folder->Release();
    svc->Release();
    return ok;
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

class NamedMutex {
public:
    explicit NamedMutex(const wchar_t* name)
        : handle_(CreateMutexW(nullptr, FALSE, name), CloseHandle) {}

    ~NamedMutex() { release(); }

    DWORD acquire(DWORD timeoutMs) {
        if (!handle_) return WAIT_FAILED;
        const DWORD result = WaitForSingleObject(handle_.get(), timeoutMs);
        owned_ = result == WAIT_OBJECT_0 || result == WAIT_ABANDONED;
        return result;
    }

    void release() {
        if (owned_) ReleaseMutex(handle_.get());
        owned_ = false;
        handle_.reset();
    }

private:
    UniqueHandle handle_;
    bool owned_ = false;
};

enum class MaintenanceAccess { Ready = 0, NoShutdownChannel = 2, UncleanShutdown = 3, Unavailable = 4 };

struct LifecycleNames {
    const wchar_t* maintenance = L"Global\\WinCompositorGuard_Maintenance_v2";
    const wchar_t* publication = L"Global\\WinCompositorGuard_Publication_v2";
    const wchar_t* daemon = MUTEX_NAME; // Also held by releases through v1.0.2.
    const wchar_t* shutdown = L"Global\\WinCompositorGuard_Shutdown_v2";
};

constexpr DWORD MAINTENANCE_WAIT_MS = 15000;
constexpr DWORD PUBLICATION_WAIT_MS = 1000;

enum class DaemonStart { Ready, AlreadyRunning, TaskMissing, Failed };

class DaemonRegistration {
public:
    explicit DaemonRegistration(const LifecycleNames& names = {})
        : names_(names), daemon_(names.daemon), request_(nullptr, CloseHandle) {}

    DaemonStart start(bool (*scheduledTaskExists)() = nullptr, DWORD timeoutMs = MAINTENANCE_WAIT_MS) {
        NamedMutex maintenance(names_.maintenance);
        if (maintenance.acquire(timeoutMs) != WAIT_OBJECT_0) return DaemonStart::Failed;
        // A scheduled or installer-launched start can run after a concurrent uninstall.
        if (scheduledTaskExists && !scheduledTaskExists()) return DaemonStart::TaskMissing;
        NamedMutex publication(names_.publication);
        if (publication.acquire(PUBLICATION_WAIT_MS) != WAIT_OBJECT_0) return DaemonStart::Failed;
        const DWORD acquired = daemon_.acquire(0);
        if (acquired == WAIT_TIMEOUT) return DaemonStart::AlreadyRunning;
        if (acquired != WAIT_OBJECT_0) return DaemonStart::Failed;

        request_.reset(CreateEventW(nullptr, TRUE, FALSE, names_.shutdown));
        // All compatible senders set and close their handle under publication, and
        // maintenance excludes new starts until it finishes. Clear any old signal
        // even if an old handle has kept the named object alive.
        if (!request_ || !ResetEvent(request_.get())) {
            request_.reset();
            daemon_.release();
            return DaemonStart::Failed;
        }
        return DaemonStart::Ready;
    }

    ~DaemonRegistration() {
        if (!request_) return;
        NamedMutex publication(names_.publication);
        const DWORD acquired = publication.acquire(PUBLICATION_WAIT_MS);
        if (acquired != WAIT_OBJECT_0 && acquired != WAIT_ABANDONED) {
            // Affinity has already been restored. Keep the channel visible until
            // we release the lease if publication is unexpectedly unavailable.
            daemon_.release();
        }
        request_.reset();
        daemon_.release();
    }

    HANDLE request() const { return request_.get(); }

private:
    LifecycleNames names_;
    NamedMutex daemon_;
    UniqueHandle request_;
};

// Keep maintenance serialized through shutdown and task/file changes. Startup
// takes the same gate, but daemon teardown only takes the publication mutex.
static MaintenanceAccess acquire_daemon_for_maintenance(
        NamedMutex& maintenance, NamedMutex& daemon, const LifecycleNames& names = {},
        DWORD timeoutMs = MAINTENANCE_WAIT_MS) {
    const auto started = GetTickCount64();
    const auto remaining = [&] {
        const auto elapsed = GetTickCount64() - started;
        return elapsed >= timeoutMs ? 0 : timeoutMs - static_cast<DWORD>(elapsed);
    };
    const DWORD gate = maintenance.acquire(timeoutMs);
    if (gate == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
    if (gate != WAIT_OBJECT_0) return MaintenanceAccess::Unavailable;
    UniqueHandle legacyProc(nullptr, CloseHandle);
    {
        NamedMutex publication(names.publication);
        const DWORD published = publication.acquire(std::min(PUBLICATION_WAIT_MS, remaining()));
        if (published == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
        if (published != WAIT_OBJECT_0) return MaintenanceAccess::Unavailable;
        const DWORD active = daemon.acquire(0);
        if (active == WAIT_OBJECT_0) return MaintenanceAccess::Ready;
        if (active == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
        if (active != WAIT_TIMEOUT) return MaintenanceAccess::Unavailable;

        UniqueHandle request(OpenEventW(EVENT_MODIFY_STATE, FALSE, names.shutdown), CloseHandle);
        if (!request) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return MaintenanceAccess::Unavailable;
            // A legacy daemon (v1.0.0-v1.0.2) can exit independently of publication.
            const DWORD retry = daemon.acquire(0);
            if (retry == WAIT_OBJECT_0) return MaintenanceAccess::Ready;
            if (retry == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
            if (retry != WAIT_TIMEOUT) return MaintenanceAccess::Unavailable;

            // Smooth upgrade path for legacy tray instances (v1.0.0-v1.0.2):
            // Their tray window handles WM_CLOSE by deleting the tray icon, restoring affinities,
            // and returning 0 from WinMain. However, v1.0.0-v1.0.2 closed hMutex without calling
            // ReleaseMutex first, so Windows reports WAIT_ABANDONED even on a clean exit (code 0).
            // Only used for the production daemon mutex so isolated test instances retain strict
            // NoShutdownChannel / UncleanShutdown semantics.
            if (std::wcscmp(names.daemon, MUTEX_NAME) == 0) {
                if (HWND hLegacy = FindWindowW(TRAY_WND_CLASS, nullptr)) {
                    DWORD oldPid = 0;
                    GetWindowThreadProcessId(hLegacy, &oldPid);
                    if (oldPid != 0 && oldPid != GetCurrentProcessId()) {
                        legacyProc.reset(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, oldPid));
                        if (legacyProc && PostMessageW(hLegacy, WM_CLOSE, 0, 0)) {
                            // Leave publication scope and wait for the legacy tray daemon to exit.
                            goto wait_for_daemon_release;
                        }
                        legacyProc.reset();
                    }
                }
            }
            return MaintenanceAccess::NoShutdownChannel;
        }
        if (!SetEvent(request.get())) return MaintenanceAccess::Unavailable;
    }
wait_for_daemon_release:
    const DWORD result = daemon.acquire(remaining());
    if (result == WAIT_OBJECT_0) return MaintenanceAccess::Ready;
    if (result == WAIT_ABANDONED) {
        if (legacyProc && WaitForSingleObject(legacyProc.get(), remaining()) == WAIT_OBJECT_0) {
            DWORD exitCode = 1;
            if (GetExitCodeProcess(legacyProc.get(), &exitCode) && exitCode == 0) {
                return MaintenanceAccess::Ready;
            }
        }
        return MaintenanceAccess::UncleanShutdown;
    }
    return MaintenanceAccess::Unavailable;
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
    BOOL ok = CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                             DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, nullptr, nullptr, &si, &pi);
    if (!ok) return false;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

enum class TaskInstall { Ready, CopyFailed, RegistrationFailed };

static TaskInstall install_autostart_task(const std::wstring& exePath, std::wstring* outInstalledExe = nullptr) {
    std::wstring targetDir = get_install_dir();
    std::wstring targetExe = targetDir + L"\\WinCompositorGuard.exe";
    if (to_lower(exePath) != to_lower(targetExe)) {
        if (!copy_file_with_retry(exePath, targetExe)) {
            return TaskInstall::CopyFailed;
        }
    }
    if (outInstalledExe) *outInstalledExe = targetExe;

    // Clean up any legacy executable left in %LOCALAPPDATA%\WinCompositorGuard (keeps config.ini intact)
    std::wstring legacyExe = get_appdata_dir() + L"\\WinCompositorGuard.exe";
    if (to_lower(legacyExe) != to_lower(targetExe) && to_lower(legacyExe) != to_lower(exePath)) {
        DeleteFileW(legacyExe.c_str());
        DeleteFileW((legacyExe + L".old").c_str());
    }

    // Build DOMAIN\Username for Task Scheduler XML (required by schtasks /XML)
    wchar_t userBuf[256]{};
    DWORD userLen = 256;
    GetUserNameW(userBuf, &userLen);
    wchar_t domBuf[256]{};
    DWORD domLen = GetEnvironmentVariableW(L"USERDOMAIN", domBuf, 256);
    std::wstring fullUser = (domLen > 0) ? (std::wstring(domBuf) + L"\\" + userBuf) : std::wstring(userBuf);

    // Windows Task Scheduler strictly requires UTF-16LE with BOM for XML import.
    // Use Parallel policy because DaemonRegistration enforces single-instance cleanly;
    // IgnoreNew could suppress a relaunch while the predecessor finishes exiting.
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
        L"    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\r\n"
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
        L"      <Arguments>--tray --scheduled</Arguments>\r\n"
        L"    </Exec>\r\n"
        L"  </Actions>\r\n"
        L"</Task>\r\n";

    ScopedCom com;
    ITaskService* svc = nullptr;
    ITaskFolder* folder = nullptr;
    if (!open_root_task_folder(&svc, &folder)) return TaskInstall::RegistrationFailed;

    VARIANT empty{};
    VariantInit(&empty);
    ScopedBstr taskName(TASK_NAME);
    ScopedBstr taskXml(xml);
    IRegisteredTask* regTask = nullptr;
    HRESULT hr = (taskName.value && taskXml.value)
        ? folder->RegisterTask(taskName.value, taskXml.value, TASK_CREATE_OR_UPDATE,
                               empty, empty, TASK_LOGON_INTERACTIVE_TOKEN, empty, &regTask)
        : E_OUTOFMEMORY;
    if (regTask) regTask->Release();
    folder->Release();
    svc->Release();
    return SUCCEEDED(hr) ? TaskInstall::Ready : TaskInstall::RegistrationFailed;
}

static bool uninstall_autostart_task() {
    ScopedCom com;
    ITaskService* svc = nullptr;
    ITaskFolder* folder = nullptr;
    if (!open_root_task_folder(&svc, &folder)) return false;
    ScopedBstr taskName(TASK_NAME);
    HRESULT hr = taskName.value ? folder->DeleteTask(taskName.value, 0) : E_OUTOFMEMORY;
    folder->Release();
    svc->Release();
    return SUCCEEDED(hr) ||
           hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
           hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
}

static const wchar_t* set_tray_autostart(bool enabled, const LifecycleNames& names = {},
                                       bool (*taskExists)() = is_autostart_installed) {
    NamedMutex maintenance(names.maintenance);
    // The shutdown loop runs on this thread. Never wait for a maintenance
    // caller that may already be waiting for this daemon to exit.
    if (maintenance.acquire(0) != WAIT_OBJECT_0) {
        return L"Another maintenance operation is active or did not finish. Retry Start with Windows.";
    }
    if (enabled == taskExists()) return nullptr;
    if (enabled && install_autostart_task(get_self_exe_path()) != TaskInstall::Ready) {
        return L"Could not enable Start with Windows. Check Task Scheduler and access to the install folder.";
    }
    if (!enabled && !uninstall_autostart_task()) {
        return L"Could not remove the WinCompositorGuard logon task. Check Task Scheduler and retry.";
    }
    return nullptr;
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
// Live Compositor & VBlank Benchmark Thread (Multi-Monitor & Multi-GPU Aware)
// ---------------------------------------------------------------------------

struct DisplayTopology {
    uint32_t primaryHz = 60;
    uint32_t maxHz = 60;
    uint32_t activeDisplays = 0;
    std::wstring primaryDeviceName;
    std::wstring maxHzDeviceName;
};

static DisplayTopology probe_active_displays() {
    DisplayTopology dt{};
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    for (DWORD i = 0; EnumDisplayDevicesW(nullptr, i, &dd, 0); ++i) {
        bool attached = (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) != 0;
        bool mirror = (dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) != 0;
        if (attached && !mirror) {
            DEVMODEW dm{};
            dm.dmSize = sizeof(dm);
            if (EnumDisplaySettingsW(dd.DeviceName, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 1) {
                uint32_t hz = dm.dmDisplayFrequency;
                dt.activeDisplays++;
                if ((dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0) {
                    dt.primaryHz = hz;
                    dt.primaryDeviceName = dd.DeviceName;
                }
                if (dt.maxHzDeviceName.empty() || hz > dt.maxHz) {
                    dt.maxHz = hz;
                    dt.maxHzDeviceName = dd.DeviceName;
                }
            }
        }
        ZeroMemory(&dd, sizeof(dd));
        dd.cb = sizeof(dd);
    }

    if (dt.activeDisplays == 0) {
        DEVMODEW dm{};
        dm.dmSize = sizeof(dm);
        if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 1) {
            dt.primaryHz = dm.dmDisplayFrequency;
            dt.maxHz = dm.dmDisplayFrequency;
            dt.activeDisplays = 1;
        }
    } else if (dt.primaryDeviceName.empty()) {
        dt.primaryHz = dt.maxHz;
        dt.primaryDeviceName = dt.maxHzDeviceName;
    }
    if (dt.maxHz < dt.primaryHz) dt.maxHz = dt.primaryHz;
    return dt;
}

static double query_dwm_compose_hz() {
    DWM_TIMING_INFO dti{};
    dti.cbSize = sizeof(dti);
    if (FAILED(DwmGetCompositionTimingInfo(nullptr, &dti))) return 0.0;
    auto ratioHz = [](const UNSIGNED_RATIO& r) -> double {
        return (r.uiDenominator > 0)
            ? (static_cast<double>(r.uiNumerator) / static_cast<double>(r.uiDenominator))
            : 0.0;
    };
    double hz = ratioHz(dti.rateCompose);
    if (hz < 20.0 || hz > 1000.0) hz = ratioHz(dti.rateRefresh);
    if ((hz < 20.0 || hz > 1000.0) && dti.qpcRefreshPeriod > 0) {
        LARGE_INTEGER freq{};
        if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) {
            hz = static_cast<double>(freq.QuadPart) / static_cast<double>(dti.qpcRefreshPeriod);
        }
    }
    return (hz >= 20.0 && hz <= 1000.0) ? hz : 0.0;
}

static bool query_output_mpo(IDXGIOutput* out) {
    if (!out) return false;
    static const GUID IID_IDXGIOutput2_local =
        {0x595e39d1, 0x2724, 0x4663, {0x99, 0xb1, 0xda, 0x96, 0x9d, 0xe2, 0x83, 0x64}};
    void* out2 = nullptr;
    bool mpo = false;
    if (SUCCEEDED(out->QueryInterface(IID_IDXGIOutput2_local, &out2)) && out2) {
        using SupportsOverlaysFn = BOOL(STDMETHODCALLTYPE*)(void*);
        auto** vtbl = *reinterpret_cast<void***>(out2);
        auto fn = reinterpret_cast<SupportsOverlaysFn>(vtbl[23]);
        mpo = (fn(out2) != FALSE);
        static_cast<IUnknown*>(out2)->Release();
    }
    return mpo;
}

struct CompositorStats {
    double dwmAvgMs = 0.0;
    double dwmP95Ms = 0.0;
    double dwmMaxMs = 0.0;
    double dwmHz = 0.0;
    double dwmTargetHz = 0.0;       // Effective DWM clock target (for stall ratio)
    double vblankAvgMs = 0.0;
    double vblankHz = 0.0;
    uint32_t primaryDisplayHz = 0;  // Primary monitor refresh rate
    uint32_t maxDisplayHz = 0;      // Highest active monitor refresh rate across all displays
    uint32_t activeDisplays = 0;
    uint32_t mpoOutputs = 0;
    uint32_t totalOutputs = 0;
    bool mpoSupported = false;      // MPO state on the highest-Hz active display
    bool valid = false;
};

// ---------------------------------------------------------------------------
// NT Process & Thread Snapshot
// ---------------------------------------------------------------------------

struct ThreadSample {
    uint32_t tid = 0;
    uint64_t creationTime = 0;
    int64_t totalTime100ns = 0;
    int64_t kernelTime100ns = 0;
    int32_t priority = 0;
    int32_t basePriority = 0;
    uint32_t contextSwitches = 0;
};

struct ProcSample {
    uint32_t pid = 0;
    uint64_t creationTime = 0;
    std::wstring name;
    std::wstring lowerName;
    DWORD sessionId = 0;
    int64_t totalTime100ns = 0;
    int64_t kernelTime100ns = 0;
    int32_t basePriority = 0;
    uint32_t handleCount = 0;
    size_t privateBytes = 0;
    size_t workingSetBytes = 0;
    std::unordered_map<uint32_t, ThreadSample> threads;
};

using ProcessSamples = std::unordered_map<uint32_t, ProcSample>;

class NtScanner {
public:
    NtScanner() {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        fnQuery_ = reinterpret_cast<PFN_NtQuerySystemInformation>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation")));
        buf_.resize(4 * 1024 * 1024);
    }

    ProcessSamples snapshot(DWORD dwmSession = 0, bool* succeeded = nullptr) {
        ProcessSamples out;
        if (succeeded) *succeeded = false;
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
            const auto& image = spi->ImageName;
            constexpr wchar_t dwmName[] = L"dwm.exe";
            const bool wanted = !dwmSession ||
                (spi->SessionId == dwmSession && image.Buffer &&
                 image.Length == sizeof(dwmName) - sizeof(wchar_t) &&
                 _wcsnicmp(image.Buffer, dwmName, std::size(dwmName) - 1) == 0);
            if (pid != 0 && wanted) {
                ProcSample ps{};
                ps.pid = pid;
                ps.creationTime = static_cast<uint64_t>(spi->CreateTime.QuadPart);
                if (spi->ImageName.Buffer && spi->ImageName.Length > 0) {
                    ps.name.assign(spi->ImageName.Buffer, spi->ImageName.Length / sizeof(wchar_t));
                } else {
                    ps.name = L"System";
                }
                ps.lowerName = to_lower(ps.name);
                ps.sessionId = spi->SessionId;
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
                    ts.creationTime = static_cast<uint64_t>(ti.CreateTime.QuadPart);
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
        if (succeeded) *succeeded = true;
        return out;
    }

private:
    PFN_NtQuerySystemInformation fnQuery_ = nullptr;
    std::vector<uint8_t> buf_;
};

struct DwmProcess {
    DWORD sessionId = 0;
    uint32_t pid = 0;
    uint64_t creationTime = 0;

    bool operator==(const DwmProcess&) const = default;
};

struct DwmThread {
    DwmProcess process;
    uint32_t tid = 0;
    uint64_t creationTime = 0;

    bool operator==(const DwmThread&) const = default;
};

static DWORD current_interactive_session() {
    DWORD sessionId = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) return 0;
    return sessionId;
}

static DwmProcess dwm_identity(const ProcSample& process) {
    return {process.sessionId, process.pid, process.creationTime};
}

static const ProcSample* find_local_dwm(
    const ProcessSamples& processes, DWORD ownSession) {
    if (!ownSession) return nullptr;

    const ProcSample* local = nullptr;
    for (const auto& [pid, process] : processes) {
        if (process.lowerName != L"dwm.exe" || process.sessionId != ownSession) continue;
        if (local || !pid || process.pid != pid || !process.creationTime) return nullptr;
        local = &process;
    }
    return local;
}

struct PendingHealInfo {
    double dwmHz = 0.0;
    double refHz = 0.0;
    double cpuPct = 0.0;
    bool severe = false;
    bool notifyOnly = false;
    int countdownSec = 10;
    bool previewOnly = false;
};

struct DwmCpu {
    DwmThread hotThread;
    double hotThreadPct = 0.0;
    double totalCpuPct = 0.0;
};

static DwmCpu sample_dwm_cpu(const ProcSample* before, const ProcSample* after, double seconds) {
    DwmCpu cpu{};
    if (!before || !after || dwm_identity(*before) != dwm_identity(*after) ||
        !std::isfinite(seconds) || seconds <= 0.0) return cpu;

    for (const auto& [tid, thread] : after->threads) {
        auto previous = before->threads.find(tid);
        if (!tid || thread.tid != tid || !thread.creationTime ||
            previous == before->threads.end() || previous->second.creationTime != thread.creationTime ||
            thread.totalTime100ns <= previous->second.totalTime100ns) continue;

        double pct = (thread.totalTime100ns - previous->second.totalTime100ns) / (seconds * 100000.0);
        cpu.totalCpuPct += pct;
        if (pct > cpu.hotThreadPct) {
            cpu.hotThread = {dwm_identity(*after), tid, thread.creationTime};
            cpu.hotThreadPct = pct;
        }
    }
    return cpu;
}

// Low-overhead probes sleep 2.5 s between windows. Allow for normal probe
// and scheduling overhead, while discarding evidence across longer gaps.
constexpr double DWM_MAX_OBSERVATION_AGE_MS = 4000.0;

class DwmStall {
public:
    bool observe(const DwmThread& thread, bool unhealthy, double startMs, double endMs,
                 double nowMs, double requiredSeconds) {
        if (!unhealthy || !thread.tid || !(startMs < endMs && endMs <= nowMs) ||
            endMs - startMs > DWM_MAX_OBSERVATION_AGE_MS ||
            nowMs - endMs > DWM_MAX_OBSERVATION_AGE_MS) {
            reset();
            return false;
        }
        if (thread == thread_ && endMs == lastEndMs_) return false;
        if (thread != thread_ || startMs < lastEndMs_ ||
            startMs - lastEndMs_ > DWM_MAX_OBSERVATION_AGE_MS) {
            thread_ = thread;
            firstEndMs_ = endMs;
        }
        lastEndMs_ = endMs;
        // Start the clock at the first confirmed bad observation.
        return endMs - firstEndMs_ >= requiredSeconds * 1000.0;
    }

    void reset() { *this = {}; }

private:
    DwmThread thread_{};
    double firstEndMs_ = 0.0;
    double lastEndMs_ = 0.0;
};

static uint64_t filetime_ticks(FILETIME stamp) {
    return (static_cast<uint64_t>(stamp.dwHighDateTime) << 32) | stamp.dwLowDateTime;
}

static std::wstring system_dwm_image() {
    wchar_t systemDir[MAX_PATH]{};
    const UINT systemLength = GetSystemDirectoryW(systemDir, MAX_PATH);
    if (!systemLength || systemLength >= MAX_PATH) return {};
    return std::wstring(systemDir, systemLength) + L"\\dwm.exe";
}

static bool matches_dwm_process(HANDLE process, const DwmProcess& target,
                                const std::wstring& expected = system_dwm_image()) {
    DWORD sessionId = 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!target.sessionId || !target.creationTime || GetProcessId(process) != target.pid ||
        !ProcessIdToSessionId(target.pid, &sessionId) || sessionId != target.sessionId ||
        !GetProcessTimes(process, &created, &exited, &kernel, &user) ||
        filetime_ticks(created) != target.creationTime) return false;

    wchar_t image[MAX_PATH]{};
    DWORD imageLength = MAX_PATH;
    if (expected.empty() || !QueryFullProcessImageNameW(process, 0, image, &imageLength)) return false;

    return CompareStringOrdinal(image, static_cast<int>(imageLength), expected.c_str(),
                                static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
}

static bool matches_dwm_thread(HANDLE thread, const DwmThread& target) {
    FILETIME created{}, exited{}, kernel{}, user{};
    return target.creationTime && GetThreadId(thread) == target.tid &&
        GetProcessIdOfThread(thread) == target.process.pid &&
        GetThreadTimes(thread, &created, &exited, &kernel, &user) &&
        filetime_ticks(created) == target.creationTime;
}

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
    std::vector<std::string> hotRunaways;
};

enum class DwmRestart : DWORD { Restarted = 0, Failed = 1, NotFound = 8 };

class StabilityEngine {
public:
    StabilityEngine(GuardConfig& cfg, const CpuTopology& topo, bool elevated, HANDLE shutdownRequest = nullptr)
        : cfg_(cfg), topo_(topo), elevated_(elevated), shutdownRequest_(shutdownRequest) {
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

#ifdef WCG_AFFINITY_LIFECYCLE_TEST
    // The test supplies candidates from disposable children and verifies the test executable's image.
    void use_dwm_test_snapshot(const ProcessSamples& samples) { testDwmSamples_ = &samples; }
#endif

    TickSummary step(
        const ProcessSamples& prev,
        const ProcessSamples& cur,
        double dtSec) {

        std::lock_guard<std::mutex> lk(mu_);
        TickSummary sum{};
        if (dtSec <= 0.05 || shutdown_pending()) return sum;

        DWORD fgPid = 0;
        if (HWND fg = GetForegroundWindow()) {
            GetWindowThreadProcessId(fg, &fgPid);
        }

        const auto sessionId = current_interactive_session();
        const auto* localDwm = find_local_dwm(cur, sessionId);
        const auto dwmCpu = sample_dwm_cpu(find_local_dwm(prev, sessionId), localDwm, dtSec);
        if (localDwm) {
            sum.dwmPid = localDwm->pid;
            sum.dwmPrivMb = localDwm->privateBytes / (1024.0 * 1024.0);
            sum.dwmHotTid = dwmCpu.hotThread.tid;
            sum.dwmHotTidCpuPct = dwmCpu.hotThreadPct;
        }

        double totalCorePct = 0.0;
        std::unordered_set<uint32_t> alivePids;
        std::unordered_set<uint32_t> aliveTids;

        // Auto-pause core isolation while any configured all-core workload (e.g. blender.exe) is running
        if (!cfg_.monitorOnly && !userPaused_) {
            std::wstring activeAutoPauseApp;
            if (!cfg_.autoPauseProcs.empty()) {
                for (const auto& [pid, p2] : cur) {
                    if (cfg_.autoPauseProcs.count(p2.lowerName) > 0) {
                        activeAutoPauseApp = p2.name;
                        break;
                    }
                }
            }
            if (!activeAutoPauseApp.empty() && !autoPaused_) {
                if (restore_owned_affinities_unlocked()) {
                    autoPaused_ = true;
                    autoPauseProcName_ = activeAutoPauseApp;
                    cfg_.paused.store(true);
                    dwmStall_.reset();
                    dwmDegraded_.reset();
                    observeDwmAfterMs_ = qpc_now_ms();
                    log("AUTO-PAUSE: Detected " + wide_to_utf8(activeAutoPauseApp) +
                        " -> restored affinities for full all-core throughput.");
                }
            } else if (activeAutoPauseApp.empty() && autoPaused_) {
                if (!shutdown_pending()) {
                    autoPaused_ = false;
                    std::wstring exitedName = std::move(autoPauseProcName_);
                    autoPauseProcName_.clear();
                    cfg_.paused.store(false);
                    observeDwmAfterMs_ = qpc_now_ms();
                    log("AUTO-RESUME: " + wide_to_utf8(exitedName) + " exited -> resuming compositor guard.");
                }
            }
        }

        for (const auto& [pid, p2] : cur) {
            alivePids.insert(pid);
            auto it1 = prev.find(pid);
            if (it1 == prev.end() || it1->second.creationTime != p2.creationTime) continue;
            const auto& p1 = it1->second;

            double procCorePct = (p2.totalTime100ns - p1.totalTime100ns) / (dtSec * 100000.0);
            if (procCorePct < 0.0) procCorePct = 0.0;
            totalCorePct += procCorePct;
            double privMb = p2.privateBytes / (1024.0 * 1024.0);

            if (&p2 == localDwm && dwm_identity(p1) == dwm_identity(p2)) {
                sum.dwmCpuPct = procCorePct;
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

                        if (!cfg_.monitorOnly && !cfg_.paused.load() && streak >= cfg_.runawayTicksBeforeDemote &&
                            !accessDeniedPids_.count(pid) && !accessDeniedTids_.count(tid)) {
                            if (demote_runaway_thread(tid, p2.name, pid, t2.priority, tPct)) {
                                totalNeutralized_++;
                            }
                        }
                    } else {
                        runawayStreaks_.erase(tid);
                    }
                }
            }

            if (cfg_.monitorOnly || cfg_.paused.load() || isExcluded) continue;
            if (accessDeniedPids_.count(pid)) continue;

            // 1. WDDM GPU Priority Shield
            if (cfg_.enforceGpuPriorities && fnSetGpuPrio_) {
                if (p2.lowerName == L"dwm.exe") {
                    ensure_gpu_priority(pid, D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME, p2.name);
                } else if (cfg_.lowGpuPrioProcs.count(p2.lowerName)) {
                    if (pid != fgPid) {
                        ensure_gpu_priority(pid, D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL, p2.name);
                    } else {
                        auto git = gpuPrioApplied_.find(pid);
                        if (git != gpuPrioApplied_.end() && git->second == (int)D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL) {
                            ensure_gpu_priority(pid, D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL, p2.name);
                        }
                    }
                }
            }

            // 2. Dynamic Core Lane Isolation (no hardcoded game list needed)
            if (cfg_.isolateInteractiveCore && topo_.workloadLaneMask != topo_.fullMask) {
                if (p2.lowerName == L"dwm.exe") {
                    apply_affinity(pid, p2, topo_.interactiveLaneMask, /*isInteractive=*/true);
                    disable_power_throttling(pid);
                } else if (!isInteractive && !isImmune) {
                    bool isHeavy = (procCorePct >= cfg_.autoIsolateCpuPct) ||
                                   (privMb >= cfg_.autoIsolatePrivMb) ||
                                   (cfg_.compilerThrottleProcs.count(p2.lowerName) > 0) ||
                                   (cfg_.lowGpuPrioProcs.count(p2.lowerName) > 0);
                    if (isHeavy) {
                        apply_affinity(pid, p2, topo_.workloadLaneMask, /*isInteractive=*/false);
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
        for (auto it = accessDeniedTids_.begin(); it != accessDeniedTids_.end(); ) {
            if (!aliveTids.count(*it)) it = accessDeniedTids_.erase(it);
            else ++it;
        }
        for (auto it = gpuPrioApplied_.begin(); it != gpuPrioApplied_.end(); ) {
            if (!alivePids.count(it->first)) it = gpuPrioApplied_.erase(it);
            else ++it;
        }
        for (auto it = affinityApplied_.begin(); it != affinityApplied_.end(); ) {
            if (WaitForSingleObject(it->second.process.get(), 0) == WAIT_OBJECT_0) {
                it = affinityApplied_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = powerThrottleDisabledPids_.begin(); it != powerThrottleDisabledPids_.end(); ) {
            if (!alivePids.count(*it)) it = powerThrottleDisabledPids_.erase(it);
            else ++it;
        }
        for (auto it = accessDeniedPids_.begin(); it != accessDeniedPids_.end(); ) {
            if (!alivePids.count(*it)) it = accessDeniedPids_.erase(it);
            else ++it;
        }

        sum.totalCpuPct = totalCorePct / std::max(1, topo_.logicalProcessors);

        return sum;
    }

    void set_heal_toast_hwnd(HWND hwnd) {
        std::lock_guard<std::mutex> lk(mu_);
        healToastHwnd_ = hwnd;
    }

    std::optional<PendingHealInfo> pending_heal_info() const {
        std::lock_guard<std::mutex> lk(mu_);
        return pendingHeal_;
    }

    DwmRestart confirm_pending_auto_heal() {
        std::lock_guard<std::mutex> lk(mu_);
        pendingHeal_.reset();
        pendingHealthyStreak_ = 0;
        dwmStall_.reset();
        dwmDegraded_.reset();
        if (!elevated_ || cfg_.monitorOnly || cfg_.paused.load() || shutdown_pending()) {
            return DwmRestart::Failed;
        }
        const auto result = restart_dwm_unlocked();
        if (result == DwmRestart::Restarted) {
            observeDwmAfterMs_ = qpc_now_ms() + cfg_.dwmHealCooldownSec * 1000.0;
        } else {
            observeDwmAfterMs_ = qpc_now_ms();
        }
        return result;
    }

    void cancel_pending_auto_heal() {
        std::lock_guard<std::mutex> lk(mu_);
        pendingHeal_.reset();
        pendingHealthyStreak_ = 0;
        dwmStall_.reset();
        dwmDegraded_.reset();
        observeDwmAfterMs_ = qpc_now_ms() + 120000.0;
        log("AUTO-HEAL: Canceled by user (snoozed for 120s).");
    }

    void observe_dwm(const DwmCpu& cpu, const CompositorStats& comp, double startMs, double endMs) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!elevated_ || cfg_.monitorOnly || cfg_.paused.load() || !cfg_.autoHealDwm ||
            cfg_.autoHealMode == AutoHealMode::Off ||
            shutdown_pending() || startMs <= observeDwmAfterMs_) {
            dwmStall_.reset();
            dwmDegraded_.reset();
            return;
        }

        const double refHz = (comp.dwmTargetHz > 30.0)
            ? comp.dwmTargetHz
            : ((comp.primaryDisplayHz > 30) ? static_cast<double>(comp.primaryDisplayHz) : comp.vblankHz);
        const bool validClock = comp.valid && comp.dwmHz > 0.0 && refHz > 30.0;
        const double ratio = validClock ? (comp.dwmHz / refHz) : 1.0;

        // Tier 1: Severe DWM stall (e.g. < 45% of refresh rate + high DWM CPU)
        const bool severeStall = validClock && ratio < cfg_.dwmHealHzRatio &&
            (cpu.hotThreadPct >= cfg_.dwmHealCpuThreshold || cpu.totalCpuPct >= cfg_.dwmHealCpuThreshold + 15.0);

        // Tier 2: Sustained degraded DWM spin/leak (e.g. < 78% refresh rate + >= 35% hot thread or >= 45% total CPU).
        // Healthy VRR/G-Sync or idle displays keep DWM CPU under ~10%, avoiding false triggers.
        const bool degradedSpin = validClock && ratio < cfg_.dwmDegradedHzRatio &&
            (cpu.hotThreadPct >= cfg_.dwmDegradedCpuThreshold || cpu.totalCpuPct >= cfg_.dwmDegradedCpuThreshold + 10.0);

        if (pendingHeal_.has_value()) {
            if (!severeStall && !degradedSpin) {
                if (++pendingHealthyStreak_ >= 2) {
                    pendingHeal_.reset();
                    pendingHealthyStreak_ = 0;
                    if (healToastHwnd_) PostMessageW(healToastHwnd_, WM_WCG_CANCEL_HEAL_TOAST, 0, 0);
                    log("AUTO-HEAL: DWM recovered on its own -> canceled countdown.");
                }
            } else {
                pendingHealthyStreak_ = 0;
            }
            return;
        }

        const double nowMs = qpc_now_ms();
        const bool triggerSevere = dwmStall_.observe(
            cpu.hotThread, severeStall, startMs, endMs, nowMs, cfg_.dwmHealSeconds);
        const DwmThread processKey = cpu.hotThread.tid
            ? DwmThread{cpu.hotThread.process, 1, 1}
            : DwmThread{};
        const bool triggerDegraded = dwmDegraded_.observe(
            processKey, degradedSpin, startMs, endMs, nowMs,
            std::max(cfg_.dwmHealSeconds, cfg_.dwmDegradedSeconds));

        if (triggerSevere || triggerDegraded) {
            dwmStall_.reset();
            dwmDegraded_.reset();
            if (healToastHwnd_ && (cfg_.autoHealMode == AutoHealMode::Countdown ||
                                   cfg_.autoHealMode == AutoHealMode::Notify)) {
                pendingHeal_ = PendingHealInfo{
                    comp.dwmHz,
                    refHz,
                    std::max(cpu.hotThreadPct, cpu.totalCpuPct),
                    triggerSevere,
                    cfg_.autoHealMode == AutoHealMode::Notify,
                    cfg_.autoHealCountdownSec,
                    false
                };
                pendingHealthyStreak_ = 0;
                log(std::string("AUTO-HEAL: DWM ") + (triggerSevere ? "stalled (" : "degraded spin (") +
                    std::to_string((int)comp.dwmHz) + "Hz / " + std::to_string((int)refHz) +
                    "Hz, CPU " + std::to_string((int)pendingHeal_->cpuPct) + "%) -> showing notification toast.");
                PostMessageW(healToastHwnd_, WM_WCG_SHOW_HEAL_TOAST, 0, 0);
                return;
            }
            log(std::string("AUTO-HEAL: DWM ") + (triggerSevere ? "stalled (" : "degraded spin (") +
                std::to_string((int)comp.dwmHz) + "Hz / " + std::to_string((int)refHz) +
                "Hz, hot thread " + std::to_string(cpu.hotThread.tid) + " at " +
                std::to_string((int)cpu.hotThreadPct) + "%, total " +
                std::to_string((int)cpu.totalCpuPct) + "%). Checking recovery target...");
            if (restart_dwm_unlocked(&cpu.hotThread, endMs) == DwmRestart::Restarted) {
                observeDwmAfterMs_ = qpc_now_ms() + cfg_.dwmHealCooldownSec * 1000.0;
            }
        }
    }

    DwmRestart restart_dwm_cleanly() {
        std::lock_guard<std::mutex> lk(mu_);
        pendingHeal_.reset();
        pendingHealthyStreak_ = 0;
        dwmStall_.reset();
        dwmDegraded_.reset();
        const auto result = restart_dwm_unlocked();
        observeDwmAfterMs_ = qpc_now_ms();
        return result;
    }

    bool set_paused(bool paused) {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_.paused.store(true);
        if (pendingHeal_.has_value()) {
            pendingHeal_.reset();
            pendingHealthyStreak_ = 0;
            if (healToastHwnd_) PostMessageW(healToastHwnd_, WM_WCG_CANCEL_HEAL_TOAST, 0, 0);
        }
        dwmStall_.reset();
        dwmDegraded_.reset();
        const bool allRestored = restore_owned_affinities_unlocked();
        observeDwmAfterMs_ = qpc_now_ms();
        if (!allRestored) {
            userPaused_ = true;
            autoPaused_ = false;
            autoPauseProcName_.clear();
            log("Could not restore every owned affinity mask. Enforcement remains paused.");
            return false;
        }
        if (!paused && shutdown_pending()) return false;
        userPaused_ = paused;
        autoPaused_ = false;
        autoPauseProcName_.clear();
        cfg_.paused.store(paused);
        return true;
    }

    bool reload_config(bool cliNoCoreIso = false, std::optional<bool> cliAutoHeal = std::nullopt) {
        GuardConfig fresh{};
        load_config_file(fresh);
        if (cliNoCoreIso) fresh.isolateInteractiveCore = false;
        if (cliAutoHeal) fresh.autoHealDwm = *cliAutoHeal;

        CpuTopology freshTopo = detect_cpu_topology(fresh.preferECore);
        apply_topology_override(freshTopo, fresh.customDwmCoreMask);

        std::lock_guard<std::mutex> lk(mu_);
        bool topoChanged = (freshTopo.interactiveLaneMask != topo_.interactiveLaneMask ||
                            freshTopo.workloadLaneMask != topo_.workloadLaneMask ||
                            !fresh.isolateInteractiveCore);
        if (topoChanged) {
            restore_owned_affinities_unlocked();
        }
        cfg_.autoHealDwm = fresh.autoHealDwm;
        cfg_.autoHealMode = fresh.autoHealMode;
        cfg_.autoHealCountdownSec = fresh.autoHealCountdownSec;
        cfg_.isolateInteractiveCore = fresh.isolateInteractiveCore;
        cfg_.preferECore = fresh.preferECore;
        cfg_.neutralizeRunawayPrio15 = fresh.neutralizeRunawayPrio15;
        cfg_.enforceGpuPriorities = fresh.enforceGpuPriorities;
        cfg_.protectShellAndHooks = fresh.protectShellAndHooks;
        cfg_.throttleCompilers = fresh.throttleCompilers;
        cfg_.autoIsolateCpuPct = fresh.autoIsolateCpuPct;
        cfg_.autoIsolatePrivMb = fresh.autoIsolatePrivMb;
        cfg_.runawayThreadCpuPct = fresh.runawayThreadCpuPct;
        cfg_.dwmHealSeconds = fresh.dwmHealSeconds;
        cfg_.compilerThrottleProcs = std::move(fresh.compilerThrottleProcs);
        cfg_.lowGpuPrioProcs = std::move(fresh.lowGpuPrioProcs);
        cfg_.hookProtectedProcs = std::move(fresh.hookProtectedProcs);
        cfg_.excludedProcs = std::move(fresh.excludedProcs);
        cfg_.customDwmCoreMask = fresh.customDwmCoreMask;
        cfg_.autoPauseProcs = std::move(fresh.autoPauseProcs);
        topo_ = freshTopo;
        dwmStall_.reset();
        dwmDegraded_.reset();
        observeDwmAfterMs_ = qpc_now_ms();
        log("Reloaded config.ini live.");
        return true;
    }

    bool is_auto_paused() const { std::lock_guard<std::mutex> lk(mu_); return autoPaused_; }
    CpuTopology topology() const { std::lock_guard<std::mutex> lk(mu_); return topo_; }

    std::vector<ActionLogEntry> logs_copy() const {
        std::lock_guard<std::mutex> lk(mu_);
        return logs_;
    }
    int total_neutralized() const { std::lock_guard<std::mutex> lk(mu_); return totalNeutralized_; }
    int total_gpu_enforced() const { std::lock_guard<std::mutex> lk(mu_); return (int)gpuPrioApplied_.size(); }
    int total_affinity_isolated() const { std::lock_guard<std::mutex> lk(mu_); return (int)affinityApplied_.size(); }
    void add_log(const std::string& msg) { std::lock_guard<std::mutex> lk(mu_); log(msg); }

private:
    bool restore_owned_affinities_unlocked() {
        for (auto it = affinityApplied_.begin(); it != affinityApplied_.end(); ) {
            const auto& owned = it->second;
            HANDLE process = owned.process.get();
            DWORD_PTR current = 0, system = 0;
            const bool restoredOrChanged = GetProcessAffinityMask(process, &current, &system) &&
                (current != owned.applied ||
                 ((owned.original & system) == owned.original &&
                  SetProcessAffinityMask(process, owned.original)));
            if (restoredOrChanged || WaitForSingleObject(process, 0) == WAIT_OBJECT_0) {
                it = affinityApplied_.erase(it);
            } else {
                ++it;
            }
        }
        return affinityApplied_.empty();
    }

    bool shutdown_pending() const {
        return g_stop.load() ||
            (shutdownRequest_ && WaitForSingleObject(shutdownRequest_, 0) != WAIT_TIMEOUT);
    }

    DwmRestart restart_dwm_unlocked(const DwmThread* expectedThread = nullptr, double observationEndMs = 0.0) {
        if (!elevated_ || shutdown_pending()) return DwmRestart::Failed;

        const auto ownSession = current_interactive_session();
        if (!ownSession) return DwmRestart::NotFound;
#ifdef WCG_AFFINITY_LIFECYCLE_TEST
        if (!testDwmSamples_) return DwmRestart::Failed;
        const auto& processes = *testDwmSamples_;
        const auto expectedImage = get_self_exe_path();
#else
        bool scanned = false;
        const auto processes = NtScanner{}.snapshot(ownSession, &scanned);
        if (!scanned) {
            log("DWM recovery skipped: could not read the process snapshot.");
            return DwmRestart::Failed;
        }
        const auto expectedImage = system_dwm_image();
#endif
        const auto* local = find_local_dwm(processes, ownSession);
        if (!local || (expectedThread && dwm_identity(*local) != expectedThread->process)) {
            log("DWM recovery skipped: no matching compositor in the guard's session.");
            return processes.empty() ? DwmRestart::NotFound : DwmRestart::Failed;
        }

        const auto target = dwm_identity(*local);
        UniqueHandle process(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION |
                                         SYNCHRONIZE, FALSE, target.pid), CloseHandle);
        if (!process || !matches_dwm_process(process.get(), target, expectedImage)) {
            log("DWM recovery skipped: could not verify the compositor process.");
            return DwmRestart::Failed;
        }

        UniqueHandle thread(nullptr, CloseHandle);
        if (expectedThread) {
            thread.reset(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, expectedThread->tid));
            if (!thread || !matches_dwm_thread(thread.get(), *expectedThread)) {
                log("DWM recovery skipped: the observed hot thread could not be verified.");
                return DwmRestart::Failed;
            }
        }

        // Act on the verified handle so PID reuse cannot redirect recovery.
        if (current_interactive_session() != target.sessionId ||
            (expectedThread && (WaitForSingleObject(thread.get(), 0) != WAIT_TIMEOUT ||
                                qpc_now_ms() - observationEndMs > DWM_MAX_OBSERVATION_AGE_MS)) ||
            WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT || shutdown_pending()) return DwmRestart::Failed;

        if (!TerminateProcess(process.get(), 0)) {
            log("DWM recovery failed, err=" + std::to_string(GetLastError()));
            return DwmRestart::Failed;
        }

        log("Cleanly restarted dwm.exe (Windows respawns fresh compositor in ~300ms).");
        gpuPrioApplied_.erase(target.pid);
        powerThrottleDisabledPids_.erase(target.pid);
        return DwmRestart::Restarted;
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
        if (!hT) {
            if (GetLastError() == ERROR_ACCESS_DENIED) accessDeniedTids_.insert(tid);
            return false;
        }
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
            const char* label = "NORMAL(2)";
            if (target == D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME) label = "REALTIME(5)";
            else if (target == D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL) label = "BELOW_NORMAL(1)";
            log("WDDM GPU Priority: " + wide_to_utf8(procName) + " (PID " + std::to_string(pid) + ") -> " + label);
        }
    }

    void apply_affinity(uint32_t pid, const ProcSample& sample, DWORD_PTR mask, bool isInteractive) {
        if (affinityApplied_.count(pid)) return;

        UniqueHandle process(open_proc_cached(pid, SYNCHRONIZE | PROCESS_SET_INFORMATION |
                                             PROCESS_QUERY_INFORMATION), CloseHandle);
        if (!process) return;
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(process.get(), &created, &exited, &kernel, &user)) return;
        const uint64_t creationTime = (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        if (creationTime != sample.creationTime) return;

        DWORD_PTR procMask = 0, sysMask = 0;
        if (!GetProcessAffinityMask(process.get(), &procMask, &sysMask) || procMask == 0) return;
        DWORD_PTR effective = mask & sysMask;
        if (!isInteractive) effective &= procMask;
        if (effective == 0 || effective == procMask) return;

        // Retain this exact process object across scans, pauses and DWM restarts.
        auto it = affinityApplied_.emplace(pid, OwnedAffinity{std::move(process), procMask, effective}).first;
        if (!SetProcessAffinityMask(it->second.process.get(), effective)) {
            affinityApplied_.erase(it);
            return;
        }
        std::ostringstream oss;
        oss << "Core Lane [" << (isInteractive ? "DWM-RESERVED" : "WORKLOAD") << "]: "
            << wide_to_utf8(sample.name) << " (PID " << pid << ") mask=0x" << std::hex << effective;
        log(oss.str());
    }

    void disable_power_throttling(uint32_t pid) {
        if (!fnSetProcInfo_ || powerThrottleDisabledPids_.count(pid)) return;
        HANDLE h = open_proc_cached(pid, PROCESS_SET_INFORMATION);
        if (!h) return;
        WCG_PROCESS_POWER_THROTTLING_STATE pts{};
        pts.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
        pts.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
        pts.StateMask = 0;
        if (fnSetProcInfo_(h, ProcessPowerThrottling, &pts, sizeof(pts))) {
            powerThrottleDisabledPids_.insert(pid);
        }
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
    HANDLE shutdownRequest_ = nullptr;
#ifdef WCG_AFFINITY_LIFECYCLE_TEST
    const ProcessSamples* testDwmSamples_ = nullptr;
#endif
    PFN_D3DKMTSetProcessSchedulingPriorityClass fnSetGpuPrio_ = nullptr;
    PFN_SetProcessInformation fnSetProcInfo_ = nullptr;

    std::unordered_map<uint32_t, int> runawayStreaks_;
    std::unordered_map<uint32_t, int> gpuPrioApplied_;
    struct OwnedAffinity {
        UniqueHandle process;
        DWORD_PTR original;
        DWORD_PTR applied;
    };
    std::unordered_map<uint32_t, OwnedAffinity> affinityApplied_;
    std::unordered_set<uint32_t> powerThrottleDisabledPids_;
    std::unordered_set<uint32_t> accessDeniedPids_;
    std::unordered_set<uint32_t> accessDeniedTids_;
    std::vector<ActionLogEntry> logs_;
    int totalNeutralized_ = 0;
    DwmStall dwmStall_;
    DwmStall dwmDegraded_;
    HWND healToastHwnd_ = nullptr;
    std::optional<PendingHealInfo> pendingHeal_;
    int pendingHealthyStreak_ = 0;
    double observeDwmAfterMs_ = 0.0;
    bool userPaused_ = false;
    bool autoPaused_ = false;
    std::wstring autoPauseProcName_;
};

class CompositorMonitor {
public:
    void start(bool lowOverhead, StabilityEngine* recovery = nullptr) {
        lowOverhead_.store(lowOverhead);
        running_.store(true);
        worker_ = std::thread([this, recovery]() { loop(recovery); });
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
    struct DxgiProbeState {
        IDXGIFactory1* factory = nullptr;
        IDXGIOutput* output = nullptr;
        std::wstring boundDevice;
        bool mpoSupported = false;
        uint32_t mpoOutputs = 0;
        uint32_t totalOutputs = 0;

        void release() {
            if (output) { output->Release(); output = nullptr; }
            if (factory) { factory->Release(); factory = nullptr; }
            boundDevice.clear();
            mpoSupported = false;
            mpoOutputs = 0;
            totalOutputs = 0;
        }

        void acquire(const DisplayTopology& disp) {
            release();
            if (FAILED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), (void**)&factory)) || !factory) {
                return;
            }
            std::wstring wantMax = to_lower(disp.maxHzDeviceName);
            std::wstring wantPri = to_lower(disp.primaryDeviceName);
            IDXGIOutput* priFallback = nullptr;
            IDXGIOutput* anyFallback = nullptr;
            bool priMpo = false;
            bool anyMpo = false;

            for (UINT aIdx = 0; ; ++aIdx) {
                IDXGIAdapter1* adapter = nullptr;
                if (FAILED(factory->EnumAdapters1(aIdx, &adapter)) || !adapter) break;
                for (UINT oIdx = 0; ; ++oIdx) {
                    IDXGIOutput* out = nullptr;
                    if (FAILED(adapter->EnumOutputs(oIdx, &out)) || !out) break;
                    DXGI_OUTPUT_DESC desc{};
                    if (SUCCEEDED(out->GetDesc(&desc)) && desc.AttachedToDesktop) {
                        totalOutputs++;
                        bool mpo = query_output_mpo(out);
                        if (mpo) mpoOutputs++;
                        std::wstring dev = to_lower(desc.DeviceName);
                        if (!output && !wantMax.empty() && dev == wantMax) {
                            output = out;
                            output->AddRef();
                            boundDevice = disp.maxHzDeviceName;
                            mpoSupported = mpo;
                        } else if (!priFallback && !wantPri.empty() && dev == wantPri) {
                            priFallback = out;
                            priFallback->AddRef();
                            priMpo = mpo;
                        } else if (!anyFallback) {
                            anyFallback = out;
                            anyFallback->AddRef();
                            anyMpo = mpo;
                        }
                    }
                    out->Release();
                }
                adapter->Release();
            }

            if (!output) {
                if (priFallback) {
                    output = priFallback;
                    priFallback = nullptr;
                    boundDevice = disp.primaryDeviceName;
                    mpoSupported = priMpo;
                } else if (anyFallback) {
                    output = anyFallback;
                    anyFallback = nullptr;
                    boundDevice = disp.maxHzDeviceName;
                    mpoSupported = anyMpo;
                }
            }
            if (priFallback) priFallback->Release();
            if (anyFallback) anyFallback->Release();
        }
    };

    void loop(StabilityEngine* recovery) {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

        DxgiProbeState dxgi{};
        DisplayTopology disp = probe_active_displays();
        dxgi.acquire(disp);
        bool observedFastDwmClock = false;

        std::optional<NtScanner> scanner;
        if (recovery) scanner.emplace();
        while (running_.load()) {
            // Re-read all active displays in case user switched refresh rates or plugged/unplugged a monitor
            disp = probe_active_displays();
            if (!dxgi.output || to_lower(dxgi.boundDevice) != to_lower(disp.maxHzDeviceName)) {
                dxgi.acquire(disp);
                observedFastDwmClock = false;
            }

            // Pair CPU deltas with this probe's DwmFlush window.
            const DWORD sessionId = scanner ? current_interactive_session() : 0;
            const double cpuStartMs = qpc_now_ms();
            const auto before = sessionId ? scanner->snapshot(sessionId) : ProcessSamples{};
            double composeHz = query_dwm_compose_hz();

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

            DwmCpu cpu{};
            if (sessionId && current_interactive_session() == sessionId) {
                const auto after = scanner->snapshot(sessionId);
                const double cpuSeconds = (qpc_now_ms() - cpuStartMs) / 1000.0;
                cpu = sample_dwm_cpu(find_local_dwm(before, sessionId), find_local_dwm(after, sessionId),
                                     cpuSeconds);
            }
            const double cpuEndMs = qpc_now_ms();

            std::vector<double> vbSamples;
            bool vblankFailed = false;
            if (dxgi.output) {
                vbSamples.reserve(48);
                double vbStart = qpc_now_ms();
                while (running_.load() && (qpc_now_ms() - vbStart) < 140.0 && vbSamples.size() < 36) {
                    double t0 = qpc_now_ms();
                    if (SUCCEEDED(dxgi.output->WaitForVBlank())) {
                        double dt = qpc_now_ms() - t0;
                        if (dt > 0.5 && dt < 100.0) vbSamples.push_back(dt);
                    } else {
                        vblankFailed = true;
                        break;
                    }
                }
            }
            if (vblankFailed) {
                // Re-enumerate on next cycle (handles DWM restart, TDR, or display hotplug)
                dxgi.release();
            }

            CompositorStats st{};
            st.mpoSupported = dxgi.mpoSupported;
            st.mpoOutputs = dxgi.mpoOutputs;
            st.totalOutputs = dxgi.totalOutputs;
            st.primaryDisplayHz = disp.primaryHz;
            st.maxDisplayHz = disp.maxHz;
            st.activeDisplays = disp.activeDisplays;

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

            // Determine the true DWM composition clock target so mixed-Hz multi-monitor setups
            // (e.g. 60Hz primary + 240Hz secondary) never false-alarm when DwmFlush() ticks at
            // the primary monitor's cadence, while still catching stalls at 240Hz if DWM ticks at 240Hz.
            if (st.valid && disp.maxHz > disp.primaryHz && st.dwmHz > disp.primaryHz * 1.15) {
                observedFastDwmClock = true;
            }
            if (composeHz >= 20.0) {
                st.dwmTargetHz = composeHz;
                if (observedFastDwmClock && disp.maxHz > st.dwmTargetHz * 1.15) {
                    st.dwmTargetHz = static_cast<double>(disp.maxHz);
                }
            } else {
                st.dwmTargetHz = static_cast<double>(observedFastDwmClock ? disp.maxHz : disp.primaryHz);
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                stats_ = st;
            }
            if (recovery && running_.load()) recovery->observe_dwm(cpu, st, cpuStartMs, cpuEndMs);
            Sleep(lowOverhead_.load() ? 2500 : 180);
        }

        dxgi.release();
    }

    std::atomic<bool> lowOverhead_{false};
    std::atomic<bool> running_{false};
    std::thread worker_;
    mutable std::mutex mu_;
    CompositorStats stats_{};
};

// ---------------------------------------------------------------------------
// Manual Read-Only Version Check (zero background network traffic, never
// downloads or executes remote binaries)
// ---------------------------------------------------------------------------

static bool http_get_text(const std::wstring& url, std::string& outStr) {
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) return false;

    HINTERNET hSess = WinHttpOpen(L"WinCompositorGuard/1.1",
                                  WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) return false;

    bool ok = false;
    HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
    if (hConn) {
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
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
                    std::vector<char> chunk(8192);
                    while (true) {
                        DWORD avail = 0;
                        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
                        DWORD toRead = std::min<DWORD>(avail, (DWORD)chunk.size());
                        DWORD read = 0;
                        if (!WinHttpReadData(hReq, chunk.data(), toRead, &read) || read == 0) break;
                        outStr.append(chunk.data(), read);
                        if (outStr.size() > 512 * 1024) break;
                    }
                    ok = !outStr.empty();
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
    }
    WinHttpCloseHandle(hSess);
    return ok;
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

enum class CheckResult { UpToDate, UpdateAvailable, Failed };

static CheckResult check_latest_release_tag(std::string& outTag) {
    outTag.clear();
    std::string apiJson;
    std::wstring apiUrl = std::wstring(L"https://api.github.com/repos/") + GITHUB_REPO_W + L"/releases/latest";
    if (!http_get_text(apiUrl, apiJson)) return CheckResult::Failed;
    outTag = extract_json_string(apiJson, "tag_name");
    if (outTag.empty()) return CheckResult::Failed;
    return is_newer_version(outTag, APP_VERSION_A) ? CheckResult::UpdateAvailable : CheckResult::UpToDate;
}

static void run_manual_update_flow() {
    static std::atomic<bool> updateBusy{false};
    bool expected = false;
    if (!updateBusy.compare_exchange_strong(expected, true)) {
        MessageBoxW(nullptr, L"An update check is already in progress.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        return;
    }

    std::thread([]() {
        struct Guard {
            std::atomic<bool>& flag;
            ~Guard() { flag.store(false); }
        } guard{updateBusy};

        std::string tag;
        auto res = check_latest_release_tag(tag);
        if (res == CheckResult::UpToDate) {
            std::wstring msgText = L"Already on the latest version (v" + std::wstring(APP_VERSION_W) + L").";
            MessageBoxW(nullptr, msgText.c_str(), APP_NAME, MB_OK | MB_ICONINFORMATION);
            return;
        }
        if (res == CheckResult::Failed) {
            MessageBoxW(nullptr, L"Could not reach GitHub API right now.", APP_NAME, MB_OK | MB_ICONWARNING);
            return;
        }

        std::wstring msgText = L"A newer version (" + utf8_to_wide(tag) +
            L") is available (installed: v" + std::wstring(APP_VERSION_W) +
            L").\n\nOpen the GitHub Releases page in your browser?";
        if (MessageBoxW(nullptr, msgText.c_str(), APP_NAME, MB_YESNO | MB_ICONINFORMATION) == IDYES) {
            std::wstring url = L"https://github.com/" + std::wstring(GITHUB_REPO_W) + L"/releases/latest";
            ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    }).detach();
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
    const auto redirected = [](DWORD stdHandle) {
        const DWORD type = GetFileType(GetStdHandle(stdHandle));
        return type == FILE_TYPE_PIPE || type == FILE_TYPE_DISK;
    };
    const bool stdoutRedirected = redirected(STD_OUTPUT_HANDLE);
    const bool stderrRedirected = redirected(STD_ERROR_HANDLE);
    if (stdoutRedirected && stderrRedirected) return;
    if (!AttachConsole(ATTACH_PARENT_PROCESS) && GetLastError() != ERROR_ACCESS_DENIED &&
        (!allowAlloc || !AllocConsole())) return;
    FILE* dummy = nullptr;
    if (!stdoutRedirected) freopen_s(&dummy, "CONOUT$", "w", stdout);
    if (!stderrRedirected) freopen_s(&dummy, "CONOUT$", "w", stderr);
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
              << (cfg.monitorOnly ? "MONITOR-ONLY" : (cfg.paused.load() ? "PAUSED" : "ACTIVE"))
              << "  |  " << (elevated ? "ADMIN (SeDebug=" : "NON-ADMIN (SeDebug=")
              << (dbgPriv ? "ON)" : "OFF)") << "\n";
    std::cout << "==============================================================================\n";

    std::string topoTag;
    if (topo.multiGroup) {
        topoTag = " [MULTI-GROUP: core-iso off]";
    } else if (topo.customOverride) {
        topoTag = " [CUSTOM MASK]";
    } else if (topo.isHybrid) {
        topoTag = topo.usingECore ? " [HYBRID: E-core]" : " [HYBRID: P-core]";
    } else if (topo.isAsymmetricX3d) {
        topoTag = " [DUAL-CCD X3D: non-X3D " + std::to_string(topo.interactiveL3Mb) +
                  "MB vs " + std::to_string(topo.vcacheL3Mb) + "MB L3]";
    } else if (topo.ccdCount >= 2) {
        topoTag = " [" + std::to_string(topo.ccdCount) + " CCDs: CCD" + std::to_string(topo.ccdCount - 1) + "]";
    }

    std::cout << "  CPU Topology : " << topo.physicalCores << "P (" << topo.perfCores << " perf"
              << (topo.isHybrid ? (", " + std::to_string(topo.effCores) + " eff") : "") << ") / "
              << topo.logicalProcessors << "L" << topoTag
              << "  |  DWM Core: 0x" << std::hex << topo.interactiveLaneMask
              << "  |  Workload: 0x" << topo.workloadLaneMask << std::dec << "\n";

    std::string mpoStr;
    if (comp.totalOutputs > 1) {
        mpoStr = std::to_string(comp.mpoOutputs) + "/" + std::to_string(comp.totalOutputs) + " displays";
    } else {
        mpoStr = comp.mpoSupported ? "ENABLED" : "DISABLED (DWM Full Composite)";
    }
    std::cout << "  System Load  : " << std::fixed << std::setprecision(1) << sum.totalCpuPct
              << "% total CPU  |  MPO Overlays: " << mpoStr
              << "  |  MMCSS Resp: " << read_mmcss_responsiveness() << "%\n";
    if (comp.activeDisplays > 1) {
        std::cout << "  Displays     : " << comp.activeDisplays << " active (primary "
                  << comp.primaryDisplayHz << " Hz, max " << comp.maxDisplayHz << " Hz)\n";
    }

    std::cout << "\n  [COMPOSITOR HEALTH]\n";
    if (comp.valid) {
        double refHz = (comp.dwmTargetHz > 30.0)
            ? comp.dwmTargetHz
            : ((comp.primaryDisplayHz > 30) ? static_cast<double>(comp.primaryDisplayHz) : comp.vblankHz);
        const char* health = "HEALTHY";
        if (refHz > 30.0 && comp.dwmHz < refHz * 0.45) health = "CRITICAL STALL";
        else if (refHz > 30.0 && comp.dwmHz < refHz * 0.80) health = "DEGRADED";
        std::cout << "    DwmFlush()      : " << std::setprecision(2) << comp.dwmAvgMs << " ms ("
                  << std::setprecision(1) << comp.dwmHz << " Hz / " << (int)std::lround(refHz)
                  << " Hz clock)  p95=" << comp.dwmP95Ms << " ms  max=" << comp.dwmMaxMs
                  << " ms  [" << health << "]\n";
        std::cout << "    WaitForVBlank() : " << std::setprecision(2) << comp.vblankAvgMs << " ms ("
                  << std::setprecision(1) << comp.vblankHz << " Hz";
        if (comp.activeDisplays > 1 && comp.maxDisplayHz > comp.primaryDisplayHz) {
            std::cout << " on " << comp.maxDisplayHz << " Hz display";
        }
        std::cout << ")\n";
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
// Native Win32 Auto-Heal Countdown Toast (zero focus steal, Win11 Fluent Dark)
// ---------------------------------------------------------------------------

class HealToastWindow {
public:
    enum class Result { None, HealNow, Canceled, TimedOut };

    void show(HINSTANCE hInst, const PendingHealInfo& info, StabilityEngine* engine, bool quitOnClose = false) {
        dismiss();
        hInst_ = hInst;
        info_ = info;
        engine_ = engine;
        quitOnClose_ = quitOnClose;
        result_ = Result::None;
        hoverBtn_ = 0;
        pressedBtn_ = 0;
        trackingMouse_ = false;
        feedbackUntilMs_ = 0.0;
        feedbackText_.clear();

        static bool classRegistered = false;
        if (!classRegistered) {
            WNDCLASSEXW wc{};
            wc.cbSize = sizeof(wc);
            wc.lpfnWndProc = wnd_proc_static;
            wc.hInstance = hInst_;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.lpszClassName = TOAST_WND_CLASS;
            RegisterClassExW(&wc);
            classRegistered = true;
        }

        // Determine monitor DPI cleanly (Win10 1607+ GetDpiForSystem fallback)
        dpi_ = 96;
        if (HMODULE u32 = GetModuleHandleW(L"user32.dll")) {
            using PFN_GetDpiForSystem = UINT(WINAPI*)();
            if (auto fn = reinterpret_cast<PFN_GetDpiForSystem>(
                    reinterpret_cast<void*>(GetProcAddress(u32, "GetDpiForSystem")))) {
                UINT d = fn();
                if (d >= 72 && d <= 480) dpi_ = static_cast<int>(d);
            }
        }

        width_ = sx(404);
        height_ = sx(152);

        RECT wa{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        targetX_ = wa.right - width_ - sx(16);
        targetY_ = wa.bottom - height_ - sx(16);

        hwnd_ = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
            TOAST_WND_CLASS,
            L"WinCompositorGuard Auto-Heal",
            WS_POPUP,
            targetX_, targetY_ + sx(10), width_, height_,
            nullptr, nullptr, hInst_, this);

        if (!hwnd_) return;

        // Re-query per-monitor DPI if available
        if (HMODULE u32 = GetModuleHandleW(L"user32.dll")) {
            using PFN_GetDpiForWindow = UINT(WINAPI*)(HWND);
            if (auto fn = reinterpret_cast<PFN_GetDpiForWindow>(
                    reinterpret_cast<void*>(GetProcAddress(u32, "GetDpiForWindow")))) {
                UINT d = fn(hwnd_);
                if (d >= 72 && d <= 480 && static_cast<int>(d) != dpi_) {
                    dpi_ = static_cast<int>(d);
                    width_ = sx(404);
                    height_ = sx(152);
                    targetX_ = wa.right - width_ - sx(16);
                    targetY_ = wa.bottom - height_ - sx(16);
                    SetWindowPos(hwnd_, HWND_TOPMOST, targetX_, targetY_ + sx(10), width_, height_,
                                 SWP_NOACTIVATE | SWP_NOZORDER);
                }
            }
        }

        // Match docs/architecture.svg & docs/benchmark.svg: #0a0c10 canvas + crisp #222730 1px hairline border
        BOOL darkMode = TRUE;
        DwmSetWindowAttribute(hwnd_, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &darkMode, sizeof(darkMode));
        DWORD cornerPref = 3 /*DWMWCP_ROUNDSMALL*/;
        DwmSetWindowAttribute(hwnd_, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &cornerPref, sizeof(cornerPref));
        COLORREF borderCol = RGB(34, 39, 48); // #222730
        DwmSetWindowAttribute(hwnd_, 34 /*DWMWA_BORDER_COLOR*/, &borderCol, sizeof(borderCol));

        update_layout();
        startMs_ = qpc_now_ms();
        totalMs_ = static_cast<double>(std::max(1, info_.countdownSec)) * 1000.0;
        SetLayeredWindowAttributes(hwnd_, 0, 1, LWA_ALPHA);
        ShowWindow(hwnd_, SW_SHOWNOACTIVATE);
        UpdateWindow(hwnd_);
        SetTimer(hwnd_, 1, 33, nullptr); // ~30 FPS smooth progress & fade
    }

    void dismiss() {
        if (hwnd_) {
            HWND h = hwnd_;
            hwnd_ = nullptr;
            KillTimer(h, 1);
            DestroyWindow(h);
        }
    }

    bool is_open() const { return hwnd_ != nullptr && IsWindow(hwnd_); }
    HWND hwnd() const { return hwnd_; }
    Result last_result() const { return result_; }

private:
    int sx(int px) const { return MulDiv(px, dpi_, 96); }

    void update_layout() {
        int pad = sx(18);
        int btnH = sx(28);
        int btnY = height_ - sx(14) - btnH;
        int healW = sx(96);
        int cancelW = sx(80);
        int gap = sx(8);
        rcHeal_ = { width_ - pad - healW, btnY, width_ - pad, btnY + btnH };
        rcCancel_ = { rcHeal_.left - gap - cancelW, btnY, rcHeal_.left - gap, btnY + btnH };
    }

    static LRESULT CALLBACK wnd_proc_static(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        HealToastWindow* self = nullptr;
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            self = reinterpret_cast<HealToastWindow*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        } else {
            self = reinterpret_cast<HealToastWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        }
        return self ? self->handle_msg(hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    void finish(Result r) {
        result_ = r;
        if (info_.previewOnly) {
            feedbackText_ = (r == Result::Canceled) ? L"Auto-heal canceled (demo)" : L"Auto-healing DWM now... (demo)";
            feedbackUntilMs_ = qpc_now_ms() + 900.0;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }
        dismiss();
        if (engine_) {
            if (r == Result::Canceled) {
                engine_->cancel_pending_auto_heal();
            } else if (r == Result::HealNow || r == Result::TimedOut) {
                engine_->confirm_pending_auto_heal();
            }
        }
        if (quitOnClose_) PostQuitMessage(0);
    }

    LRESULT handle_msg(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        if (msg == WM_MOUSEACTIVATE) {
            return MA_NOACTIVATE; // Never steal focus from games or active windows!
        }
        if (msg == WM_TIMER && wParam == 1) {
            double now = qpc_now_ms();
            if (feedbackUntilMs_ > 0.0) {
                if (now >= feedbackUntilMs_) {
                    dismiss();
                    if (quitOnClose_) PostQuitMessage(0);
                }
                return 0;
            }
            double elapsed = now - startMs_;
            // Smooth 180 ms fade-in + slide-up animation
            if (elapsed <= 200.0) {
                double t = std::clamp(elapsed / 180.0, 0.0, 1.0);
                double ease = 1.0 - (1.0 - t) * (1.0 - t) * (1.0 - t);
                BYTE alpha = static_cast<BYTE>(std::lround(248.0 * ease));
                int curY = targetY_ + static_cast<int>(std::lround(sx(12) * (1.0 - ease)));
                SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA);
                SetWindowPos(hwnd, HWND_TOPMOST, targetX_, curY, 0, 0,
                             SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER);
            } else {
                SetLayeredWindowAttributes(hwnd, 0, 248, LWA_ALPHA);
            }

            if (!info_.notifyOnly && elapsed >= totalMs_) {
                finish(Result::TimedOut);
                return 0;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (msg == WM_MOUSEMOVE) {
            POINT pt{ (short)LOWORD(lParam), (short)HIWORD(lParam) };
            int newHover = 0;
            if (PtInRect(&rcHeal_, pt)) newHover = 1;
            else if (PtInRect(&rcCancel_, pt)) newHover = 2;
            if (!trackingMouse_) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                trackingMouse_ = true;
            }
            if (newHover != hoverBtn_) {
                hoverBtn_ = newHover;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        if (msg == WM_MOUSELEAVE) {
            trackingMouse_ = false;
            if (hoverBtn_ != 0 || pressedBtn_ != 0) {
                hoverBtn_ = 0;
                pressedBtn_ = 0;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        if (msg == WM_SETCURSOR) {
            if (LOWORD(lParam) == HTCLIENT && hoverBtn_ != 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }
        if (msg == WM_LBUTTONDOWN) {
            POINT pt{ (short)LOWORD(lParam), (short)HIWORD(lParam) };
            if (PtInRect(&rcHeal_, pt)) pressedBtn_ = 1;
            else if (PtInRect(&rcCancel_, pt)) pressedBtn_ = 2;
            else pressedBtn_ = 0;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        if (msg == WM_LBUTTONUP) {
            POINT pt{ (short)LOWORD(lParam), (short)HIWORD(lParam) };
            int hit = 0;
            if (PtInRect(&rcHeal_, pt)) hit = 1;
            else if (PtInRect(&rcCancel_, pt)) hit = 2;
            int wasPressed = pressedBtn_;
            pressedBtn_ = 0;
            if (hit == 1 && wasPressed == 1 && feedbackUntilMs_ == 0.0) {
                finish(Result::HealNow);
            } else if (hit == 2 && wasPressed == 2 && feedbackUntilMs_ == 0.0) {
                finish(Result::Canceled);
            } else {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            paint(hdc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    static void fill_box(HDC dc, RECT r, COLORREF fill, COLORREF border, bool hasBorder) {
        HBRUSH br = CreateSolidBrush(fill);
        FillRect(dc, &r, br);
        DeleteObject(br);
        if (hasBorder) {
            HBRUSH bBr = CreateSolidBrush(border);
            FrameRect(dc, &r, bBr);
            DeleteObject(bBr);
        }
    }

    HFONT make_font(int ptPx, int weight, const wchar_t* face = L"Segoe UI") const {
        return CreateFontW(
            -sx(ptPx), 0, 0, 0, weight, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, face);
    }

    void paint(HDC screenDc) {
        // Palette taken verbatim from docs/architecture.svg & docs/benchmark.svg:
        // #0a0c10 void | #12161d surface | #222730 hairline | #2b313c track/hover
        // #3b434e active border | #5c6570 muted | #8b949e secondary | #e8edf2 primary | #f0f4f8 stark accent
        constexpr COLORREF cVoid       = RGB(10, 12, 16);    // #0a0c10
        constexpr COLORREF cSurface    = RGB(18, 22, 29);    // #12161d
        constexpr COLORREF cHairline   = RGB(34, 39, 48);    // #222730
        constexpr COLORREF cHover      = RGB(30, 35, 45);
        constexpr COLORREF cTrack      = RGB(43, 49, 60);    // #2b313c
        constexpr COLORREF cBorderHi   = RGB(59, 67, 78);    // #3b434e
        constexpr COLORREF cMuted      = RGB(92, 101, 112);  // #5c6570
        constexpr COLORREF cSecondary  = RGB(139, 148, 158); // #8b949e
        constexpr COLORREF cPrimary    = RGB(232, 237, 242); // #e8edf2
        constexpr COLORREF cStark      = RGB(240, 244, 248); // #f0f4f8

        HDC dc = CreateCompatibleDC(screenDc);
        HBITMAP bmp = CreateCompatibleBitmap(screenDc, width_, height_);
        HGDIOBJ oldBmp = SelectObject(dc, bmp);

        // Deep #0a0c10 void background
        RECT full{ 0, 0, width_, height_ };
        fill_box(dc, full, cVoid, 0, false);

        SetBkMode(dc, TRANSPARENT);
        int pad = sx(18);

        HFONT fHeader = make_font(12, FW_BOLD);
        HFONT fTitle  = make_font(15, FW_BOLD);
        HFONT fSub    = make_font(11, FW_NORMAL);
        HFONT fMono   = make_font(11, FW_SEMIBOLD, L"Consolas");
        HFONT fTag    = make_font(10, FW_BOLD, L"Consolas");
        HFONT fBtn    = make_font(11, FW_BOLD);

        // Header row (matching architecture.svg / benchmark.svg top bar)
        HGDIOBJ oldFont = SelectObject(dc, fHeader);
        SetTextColor(dc, cPrimary);
        RECT rcApp{ pad, sx(11), width_ / 2 + sx(10), sx(31) };
        DrawTextW(dc, L"WinCompositorGuard", -1, &rcApp, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Crisp rectangular metric cell on the right (#12161d fill + #222730 1px border)
        wchar_t badge[64]{};
        std::swprintf(badge, 64, L"%.0f/%.0f Hz | %.0f%% CPU", info_.dwmHz, info_.refHz, info_.cpuPct);
        SelectObject(dc, fMono);
        SIZE badgeSz{};
        GetTextExtentPoint32W(dc, badge, static_cast<int>(std::wcslen(badge)), &badgeSz);
        RECT rcBadge{ width_ - pad - badgeSz.cx - sx(14), sx(11), width_ - pad, sx(31) };
        fill_box(dc, rcBadge, cSurface, cHairline, true);
        SetTextColor(dc, cSecondary);
        DrawTextW(dc, badge, -1, &rcBadge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        // Signature 1px #222730 horizontal hairline rule beneath header
        RECT rcRule{ pad, sx(39), width_ - pad, sx(40) };
        fill_box(dc, rcRule, cHairline, 0, false);

        // Main headline with live countdown ("Auto-healing DWM in 10s...")
        double elapsed = std::max(0.0, qpc_now_ms() - startMs_);
        double frac = info_.notifyOnly ? 1.0 : std::clamp(1.0 - elapsed / totalMs_, 0.0, 1.0);
        int secsLeft = info_.notifyOnly ? 0 : std::max(1, static_cast<int>(std::ceil((totalMs_ - elapsed) / 1000.0)));

        wchar_t title[96]{};
        if (!feedbackText_.empty()) {
            wcsncpy_s(title, feedbackText_.c_str(), _TRUNCATE);
        } else if (info_.notifyOnly) {
            wcsncpy_s(title, info_.severe ? L"DWM compositor stalled" : L"DWM compositor degraded", _TRUNCATE);
        } else {
            std::swprintf(title, 96, L"Auto-healing DWM in %ds...", secsLeft);
        }
        SelectObject(dc, fTitle);
        SetTextColor(dc, cPrimary);
        RECT rcTitle{ pad, sx(48), width_ - pad, sx(70) };
        DrawTextW(dc, title, -1, &rcTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Subtitle in #8b949e
        SelectObject(dc, fSub);
        SetTextColor(dc, cSecondary);
        RECT rcSub{ pad, sx(70), width_ - pad, sx(88) };
        DrawTextW(dc, L"Brief ~300 ms screen blink, open apps stay running", -1, &rcSub,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Signature benchmark.svg flat rectangular progress bar (#12161d track + #f0f4f8 stark fill)
        RECT rcTrack{ pad, sx(95), width_ - pad, sx(101) };
        fill_box(dc, rcTrack, cSurface, cHairline, true);
        if (feedbackUntilMs_ == 0.0 && frac > 0.005) {
            int innerW = (rcTrack.right - rcTrack.left) - 2;
            int fillW = std::max(2, static_cast<int>(std::lround(innerW * frac)));
            RECT rcFill{ rcTrack.left + 1, rcTrack.top + 1, rcTrack.left + 1 + fillW, rcTrack.bottom - 1 };
            fill_box(dc, rcFill, cStark, 0, false);
        }

        // Bottom-left legend swatch + state label (matching benchmark.svg legend style)
        int swatchY = rcHeal_.top + (rcHeal_.bottom - rcHeal_.top - sx(8)) / 2;
        RECT rcSwatch{ pad, swatchY, pad + sx(8), swatchY + sx(8) };
        fill_box(dc, rcSwatch, info_.severe ? cStark : cTrack, info_.severe ? cStark : cBorderHi, true);

        SelectObject(dc, fTag);
        SetTextColor(dc, cMuted);
        RECT rcState{ pad + sx(14), rcHeal_.top, rcCancel_.left - sx(8), rcHeal_.bottom };
        DrawTextW(dc, info_.severe ? L"DWM STALLED" : L"DWM DEGRADED", -1, &rcState,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // Cancel button (#12161d surface + #222730 border, matching architecture.svg workload cells)
        COLORREF cancelFill = (pressedBtn_ == 2) ? cTrack :
                              (hoverBtn_ == 2)   ? cHover : cSurface;
        COLORREF cancelBdr  = (hoverBtn_ == 2 || pressedBtn_ == 2) ? cBorderHi : cHairline;
        fill_box(dc, rcCancel_, cancelFill, cancelBdr, true);
        SelectObject(dc, fBtn);
        SetTextColor(dc, (hoverBtn_ == 2) ? cPrimary : cSecondary);
        DrawTextW(dc, L"Cancel", -1, &rcCancel_, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        // Heal Now primary button (inverted #f0f4f8 stark block + #0a0c10 text, matching architecture.svg DWM cell)
        COLORREF healFill = (pressedBtn_ == 1) ? RGB(208, 214, 222) :
                            (hoverBtn_ == 1)   ? RGB(255, 255, 255) : cStark;
        fill_box(dc, rcHeal_, healFill, healFill, true);
        SetTextColor(dc, cVoid);
        DrawTextW(dc, L"Heal Now", -1, &rcHeal_, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        SelectObject(dc, oldFont);
        DeleteObject(fHeader);
        DeleteObject(fTitle);
        DeleteObject(fSub);
        DeleteObject(fMono);
        DeleteObject(fTag);
        DeleteObject(fBtn);

        BitBlt(screenDc, 0, 0, width_, height_, dc, 0, 0, SRCCOPY);
        SelectObject(dc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(dc);
    }

    HINSTANCE hInst_ = nullptr;
    HWND hwnd_ = nullptr;
    StabilityEngine* engine_ = nullptr;
    PendingHealInfo info_{};
    bool quitOnClose_ = false;
    Result result_ = Result::None;
    int dpi_ = 96;
    int width_ = 396;
    int height_ = 146;
    int targetX_ = 0;
    int targetY_ = 0;
    RECT rcHeal_{};
    RECT rcCancel_{};
    int hoverBtn_ = 0;
    int pressedBtn_ = 0;
    bool trackingMouse_ = false;
    double startMs_ = 0.0;
    double totalMs_ = 10000.0;
    double feedbackUntilMs_ = 0.0;
    std::wstring feedbackText_;
};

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
    HINSTANCE hInst = nullptr;
    HealToastWindow healToast;
    HANDLE shutdownRequest = nullptr;
    bool autoStartCached = false;
    bool cliNoCoreIso = false;
    std::optional<bool> cliAutoHeal;
};

static TrayContext* g_tray = nullptr;
static UINT g_wmTaskbarCreated = 0;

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

    double refHz = (comp.dwmTargetHz > 30.0)
        ? comp.dwmTargetHz
        : static_cast<double>(comp.primaryDisplayHz);

    HICON icon = g_tray->iconGreen;
    const wchar_t* state = L"OK";
    if (g_tray->cfg->paused.load()) {
        icon = g_tray->iconGray;
        if (g_tray->engine->total_affinity_isolated() > 0) {
            state = L"PAUSED, AFFINITY RESTORE PENDING";
        } else if (g_tray->engine->is_auto_paused()) {
            state = L"AUTO-PAUSED";
        } else {
            state = L"PAUSED";
        }
    } else if (comp.valid && refHz > 30.0) {
        double ratio = comp.dwmHz / refHz;
        if (ratio < 0.45) { icon = g_tray->iconRed; state = L"STALLED"; }
        else if (ratio < 0.80) { icon = g_tray->iconYellow; state = L"DEGRADED"; }
    }

    wchar_t tip[128]{};
    if (comp.valid) {
        unsigned targetHz = (unsigned)std::lround(refHz > 0.0 ? refHz : (double)comp.maxDisplayHz);
        if (comp.maxDisplayHz > targetHz + 2) {
            std::swprintf(tip, 128, L"WinCompositorGuard v%ls | DWM %.0f/%u Hz (max %u Hz) [%ls]",
                          APP_VERSION_W, comp.dwmHz, targetHz, comp.maxDisplayHz, state);
        } else {
            std::swprintf(tip, 128, L"WinCompositorGuard v%ls | DWM %.0f/%u Hz [%ls]",
                          APP_VERSION_W, comp.dwmHz, targetHz, state);
        }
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
                double refHz = (comp.dwmTargetHz > 30.0) ? comp.dwmTargetHz : static_cast<double>(comp.primaryDisplayHz);
                unsigned targetHz = (unsigned)std::lround(refHz > 0.0 ? refHz : (double)comp.maxDisplayHz);
                if (comp.maxDisplayHz > targetHz + 2) {
                    std::swprintf(hdr, 128, L"DWM: %.1f / %u Hz (max %u Hz, %.2f ms)",
                                  comp.dwmHz, targetHz, comp.maxDisplayHz, comp.dwmAvgMs);
                } else {
                    std::swprintf(hdr, 128, L"DWM: %.1f / %u Hz (%.2f ms)",
                                  comp.dwmHz, targetHz, comp.dwmAvgMs);
                }
            } else {
                std::swprintf(hdr, 128, L"WinCompositorGuard v%ls", APP_VERSION_W);
            }

            AppendMenuW(menu, MF_STRING | MF_DISABLED, ID_MENU_STATUS, hdr);
            AppendMenuW(menu, MF_STRING, ID_MENU_DASHBOARD, L"Live Monitor");
            AppendMenuW(menu, MF_STRING, ID_MENU_OPEN_CONFIG, L"Open Config");
            AppendMenuW(menu, MF_STRING, ID_MENU_RELOAD_CONFIG, L"Reload Config");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

            AppendMenuW(menu, MF_STRING, ID_MENU_HEAL_DWM_NOW, L"Restart DWM");
            AppendMenuW(menu, MF_STRING, ID_MENU_CHECK_UPDATE, L"Check for Updates");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);

            bool autoStart = g_tray->autoStartCached;
            bool isPaused = g_tray->cfg->paused.load();
            AppendMenuW(menu, MF_STRING | (autoStart ? MF_CHECKED : 0), ID_MENU_AUTOSTART, L"Start with Windows");
            AppendMenuW(menu, MF_STRING | (isPaused ? MF_CHECKED : 0), ID_MENU_PAUSE, L"Pause");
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
                case ID_MENU_OPEN_CONFIG: {
                    std::wstring cfgPath = get_config_path();
                    write_default_config_if_missing(cfgPath);
                    ShellExecuteW(nullptr, L"open", cfgPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    break;
                }
                case ID_MENU_RELOAD_CONFIG: {
                    g_tray->engine->reload_config(g_tray->cliNoCoreIso, g_tray->cliAutoHeal);
                    g_tray->topo = g_tray->engine->topology();
                    update_tray_icon_and_tip();
                    break;
                }
                case ID_MENU_AUTOSTART: {
                    if (const auto* failure = set_tray_autostart(!autoStart)) {
                        NOTIFYICONDATAW notice = g_tray->nid;
                        notice.uFlags = NIF_INFO;
                        notice.dwInfoFlags = NIIF_WARNING;
                        wcscpy_s(notice.szInfoTitle, APP_NAME);
                        wcscpy_s(notice.szInfo, failure);
                        Shell_NotifyIconW(NIM_MODIFY, &notice);
                        g_tray->autoStartCached = is_autostart_installed();
                    } else {
                        g_tray->autoStartCached = !autoStart;
                    }
                    break;
                }
                case ID_MENU_HEAL_DWM_NOW: {
                    g_tray->healToast.dismiss();
                    g_tray->engine->restart_dwm_cleanly();
                    break;
                }
                case ID_MENU_CHECK_UPDATE: {
                    run_manual_update_flow();
                    break;
                }
                case ID_MENU_PAUSE: {
                    g_tray->engine->set_paused(!g_tray->cfg->paused.load());
                    update_tray_icon_and_tip();
                    break;
                }
                case ID_MENU_EXIT:
                    SetEvent(g_tray->shutdownRequest);
                    break;
                default:
                    break;
            }
        }
        return 0;
    }
    if (msg == WM_WCG_SHOW_HEAL_TOAST && g_tray) {
        if (auto info = g_tray->engine->pending_heal_info()) {
            g_tray->healToast.show(g_tray->hInst, *info, g_tray->engine);
        }
        return 0;
    }
    if (msg == WM_WCG_CANCEL_HEAL_TOAST && g_tray) {
        g_tray->healToast.dismiss();
        return 0;
    }
    if (msg == WM_TIMER && wParam == 1) {
        update_tray_icon_and_tip();
        return 0;
    }
    if (msg == WM_CLOSE) {
        if (g_tray) SetEvent(g_tray->shutdownRequest);
        return 0;
    }
    if (msg == WM_ENDSESSION && wParam && g_tray) {
        // Windows may terminate the process before the message loop resumes.
        SetEvent(g_tray->shutdownRequest);
        g_tray->engine->set_paused(true);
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
        << "  --install            Copy to %ProgramFiles%\\WinCompositorGuard, register zero-UAC logon task, fix MMCSS, and start\n"
        << "  --uninstall          Stop daemon and remove Windows logon task\n"
        << "  --heal-dwm           Perform clean dwm.exe restart (~300ms) and exit\n"
        << "  --no-auto-heal       Disable automatic DWM stall restart\n"
        << "  --no-core-iso        Disable dedicated interactive core isolation\n"
        << "  --help               Show this help\n";
}

enum class OneShot { None, Install, Uninstall, Heal };

constexpr DWORD INSTALL_COPY_FAILED = 5;
constexpr DWORD TASK_REGISTRATION_FAILED = 6;
constexpr DWORD INSTALLED_START_FAILED = 7;

struct ChildExit {
    std::optional<DWORD> code;
    DWORD error = ERROR_SUCCESS;
};

static ChildExit launch_and_wait(const std::wstring& image, const wchar_t* args, const wchar_t* verb) {
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = verb;
    launch.lpFile = image.c_str();
    launch.lpParameters = args;
    launch.nShow = SW_HIDE;
    if (!ShellExecuteExW(&launch)) return {std::nullopt, GetLastError()};

    UniqueHandle child(launch.hProcess, CloseHandle);
    if (!child) return {std::nullopt, ERROR_INVALID_HANDLE};
    if (WaitForSingleObject(child.get(), INFINITE) != WAIT_OBJECT_0) {
        return {std::nullopt, GetLastError()};
    }
    DWORD code = 0;
    if (!GetExitCodeProcess(child.get(), &code)) return {std::nullopt, GetLastError()};
    return {code};
}

static int report_one_shot(OneShot command, DWORD status) {
    if (status == 0) {
        if (command == OneShot::Uninstall) {
            attach_or_alloc_console(false);
            std::cout << "WinCompositorGuard startup task removed and daemon stopped.\n";
        }
        return 0;
    }

    attach_or_alloc_console(false);
    switch (status) {
        case static_cast<DWORD>(MaintenanceAccess::NoShutdownChannel):
            std::cerr << "The active instance has no compatible shutdown channel. If it is a legacy "
                         "version, disable its logon task and reboot before retrying.\n";
            break;
        case static_cast<DWORD>(MaintenanceAccess::UncleanShutdown):
            std::cerr << "A previous operation exited without completing the affinity handoff. "
                         "Reboot before retrying.\n";
            break;
        case static_cast<DWORD>(MaintenanceAccess::Unavailable):
            std::cerr << "Could not obtain maintenance access or confirm that the daemon restored affinity. "
                         "Wait for other maintenance to finish, close any tray menus or dialogs, then retry.\n";
            break;
        case INSTALL_COPY_FAILED:
            std::cerr << "Could not copy the executable to %ProgramFiles%\\WinCompositorGuard. "
                         "Check access to the install folder and retry.\n";
            break;
        case TASK_REGISTRATION_FAILED:
            std::cerr << "Could not register the WinCompositorGuard logon task. "
                         "Check Task Scheduler and retry.\n";
            break;
        case INSTALLED_START_FAILED:
            std::cerr << "The logon task was registered, but launch could not be confirmed. "
                         "Try starting the WinCompositorGuard task in Task Scheduler.\n";
            break;
        case static_cast<DWORD>(DwmRestart::NotFound):
            std::cerr << "Could not find a running Desktop Window Manager. Retry from an interactive Windows session.\n";
            break;
        default:
            if (command == OneShot::Uninstall && status == 1) {
                std::cerr << "Could not remove the WinCompositorGuard logon task. Check Task Scheduler and retry.\n";
            } else if (command == OneShot::Heal && status == 1) {
                std::cerr << "Could not restart Desktop Window Manager. Retry from an elevated interactive terminal.\n";
            } else {
                std::cerr << "WinCompositorGuard maintenance failed with exit code " << status << ".\n";
            }
    }
    return static_cast<int>(status);
}

static DWORD run_setup(OneShot command) {
    const LifecycleNames names;
    NamedMutex maintenance(names.maintenance);
    NamedMutex daemon(names.daemon);
    const auto access = acquire_daemon_for_maintenance(maintenance, daemon, names);
    if (access != MaintenanceAccess::Ready) return static_cast<DWORD>(access);
    if (command == OneShot::Uninstall) return uninstall_autostart_task() ? 0 : 1;

    std::wstring installedExe;
    const auto installed = install_autostart_task(get_self_exe_path(), &installedExe);
    if (installed == TaskInstall::CopyFailed) return INSTALL_COPY_FAILED;
    if (installed != TaskInstall::Ready) return TASK_REGISTRATION_FAILED;
    if (read_mmcss_responsiveness() == 0) fix_mmcss_responsiveness();

    // Keep the maintenance gate until the launch request is issued. A scheduled
    // start then takes the gate and checks that the task still exists.
    // Prefer Task Scheduler COM API so Start-Process -Wait won't follow the daemon.
    if (run_autostart_task()) return 0;
    return launch_detached(installedExe, L"--tray --scheduled") ? 0 : INSTALLED_START_FAILED;
}

// ---------------------------------------------------------------------------
// Entry Point (Windows GUI Subsystem: zero console flash!)
// ---------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR commandTail, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    GuardConfig cfg{};

    bool silentMode = false;
    bool onceMode = false;
    bool installMode = false;
    bool uninstallMode = false;
    bool healNowMode = false;
    bool helpMode = false;
    bool previewToastMode = false;
    bool previewToastSevere = false;
    bool previewToastNotify = false;
    bool scheduledStart = false;
    bool disableCoreIsolation = false;
    std::optional<bool> autoHealOverride;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = to_lower(argv[i]);
        if (a == L"--monitor") cfg.monitorOnly = true;
        else if (a == L"--once") { cfg.monitorOnly = true; onceMode = true; }
        else if (a == L"--silent" || a == L"--daemon") silentMode = true;
        else if (a == L"--tray") silentMode = false;
        else if (a == L"--scheduled") scheduledStart = true;
        else if (a == L"--install") installMode = true;
        else if (a == L"--uninstall") uninstallMode = true;
        else if (a == L"--heal-dwm" || a == L"--heal-dwm-now" || a == L"--heal-now") healNowMode = true;
        else if (a == L"--auto-heal-dwm") autoHealOverride = true;
        else if (a == L"--no-auto-heal") autoHealOverride = false;
        else if (a == L"--no-core-iso") disableCoreIsolation = true;
        else if (a == L"--preview-heal-toast") previewToastMode = true;
        else if (a == L"--preview-heal-toast-severe") { previewToastMode = true; previewToastSevere = true; }
        else if (a == L"--preview-heal-toast-notify") { previewToastMode = true; previewToastNotify = true; }
        else if (a == L"--help" || a == L"-h" || a == L"/?") helpMode = true;
    }
    if (argv) LocalFree(argv);

    if (helpMode) {
        attach_or_alloc_console(true);
        print_help();
        return 0;
    }

    if (previewToastMode) {
        PendingHealInfo demo{};
        demo.dwmHz = previewToastSevere ? 58.0 : 149.0;
        demo.refHz = 240.0;
        demo.cpuPct = previewToastSevere ? 84.0 : 58.0;
        demo.severe = previewToastSevere;
        demo.notifyOnly = previewToastNotify;
        demo.countdownSec = 10;
        demo.previewOnly = true;

        HealToastWindow toast;
        toast.show(hInst, demo, nullptr, /*quitOnClose=*/true);
        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        toast.dismiss();
        return 0;
    }

    bool elevated = is_running_elevated();

    OneShot command = OneShot::None;
    if (uninstallMode) command = OneShot::Uninstall;
    else if (installMode) command = OneShot::Install;
    else if (healNowMode) command = OneShot::Heal;

    if (!elevated && (command != OneShot::None || !cfg.monitorOnly)) {
        const auto self = get_self_exe_path();
        if (command == OneShot::None) {
            HINSTANCE res = ShellExecuteW(nullptr, L"runas", self.c_str(), commandTail, nullptr, SW_SHOWNORMAL);
            return (reinterpret_cast<INT_PTR>(res) > 32) ? 0 : 1;
        }
        const auto child = launch_and_wait(self, commandTail, L"runas");
        if (child.code) return report_one_shot(command, *child.code);
        attach_or_alloc_console(false);
        if (child.error == ERROR_CANCELLED) {
            std::cerr << "Elevation was canceled. Approve the UAC prompt or retry from an elevated terminal.\n";
        } else {
            std::cerr << "Could not obtain the elevated command's exit status (Windows error " << child.error
                      << "). Check permissions and retry from an elevated terminal.\n";
        }
        return 1;
    }
    if (command == OneShot::Uninstall || command == OneShot::Install) {
        return report_one_shot(command, run_setup(command));
    }

    std::optional<NamedMutex> healGate;
    if (command == OneShot::Heal) {
        cfg.monitorOnly = false;
        healGate.emplace(LifecycleNames{}.maintenance);
        const auto gate = healGate->acquire(MAINTENANCE_WAIT_MS);
        if (gate != WAIT_OBJECT_0) {
            healGate.reset();
            return report_one_shot(command, static_cast<DWORD>(gate == WAIT_ABANDONED
                ? MaintenanceAccess::UncleanShutdown : MaintenanceAccess::Unavailable));
        }
    }

    std::optional<DaemonRegistration> daemon;
    if (!cfg.monitorOnly && command == OneShot::None) {
        daemon.emplace();
        const auto started = daemon->start(scheduledStart ? is_autostart_installed : nullptr);
        if (started != DaemonStart::Ready) return started == DaemonStart::Failed ? 1 : 0;
        // Clean up any leftover .old binary from a previous update.
        DeleteFileW((get_self_exe_path() + L".old").c_str());
    }

    load_config_file(cfg);
    if (disableCoreIsolation) cfg.isolateInteractiveCore = false;
    if (autoHealOverride) cfg.autoHealDwm = *autoHealOverride;

    // Automatically fix MMCSS SystemResponsiveness = 0 -> 10 when running elevated
    if (elevated && !cfg.monitorOnly && read_mmcss_responsiveness() == 0) {
        fix_mmcss_responsiveness();
    }

    bool dbgPriv = enable_privilege(L"SeDebugPrivilege");
    enable_privilege(L"SeIncreaseBasePriorityPrivilege");

    CpuTopology topo = detect_cpu_topology(cfg.preferECore);
    apply_topology_override(topo, cfg.customDwmCoreMask);
    StabilityEngine engine(cfg, topo, elevated, daemon ? daemon->request() : nullptr);

    if (command == OneShot::Heal) {
        const auto status = engine.restart_dwm_cleanly();
        healGate.reset();
        return report_one_shot(command, static_cast<DWORD>(status));
    }

    NtScanner scanner;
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
            auto sum = engine.step(prevSnap, curSnap, dtSec);
            print_dashboard(cfg, topo, elevated, dbgPriv, comp, sum, engine, /*clearScreen=*/!onceMode);
            prevSnap = std::move(curSnap);
            prevTime = curTime;
            if (onceMode) break;
        }
        compMon.stop();
        return 0;
    }

    UniqueHandle stopWorker(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    if (!stopWorker) return 1;

    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);

    CompositorMonitor compMon;
    compMon.start(/*lowOverhead=*/true, &engine);

    // Background enforcement worker thread
    std::thread guardThread([&]() {
        auto prevSnap = scanner.snapshot();
        double prevTime = qpc_now_ms();
        while (WaitForSingleObject(stopWorker.get(), cfg.pollIntervalMs) == WAIT_TIMEOUT) {
            auto curSnap = scanner.snapshot();
            double curTime = qpc_now_ms();
            double dtSec = (curTime - prevTime) / 1000.0;
            engine.step(prevSnap, curSnap, dtSec);
            prevSnap = std::move(curSnap);
            prevTime = curTime;
        }
    });

    TrayContext ctx{};
    HWND hwnd = nullptr;
    if (!silentMode) {
        // Hidden top-level window (NOT HWND_MESSAGE) so we receive TaskbarCreated broadcasts!
        g_wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = tray_wnd_proc;
        wc.hInstance = hInst;
        wc.lpszClassName = TRAY_WND_CLASS;
        RegisterClassExW(&wc);

        hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, APP_NAME, WS_POPUP,
                              0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);
    }

    if (hwnd) {
        ctx.cfg = &cfg;
        ctx.topo = topo;
        ctx.compMon = &compMon;
        ctx.engine = &engine;
        ctx.hwnd = hwnd;
        ctx.hInst = hInst;
        ctx.shutdownRequest = daemon->request();
        engine.set_heal_toast_hwnd(hwnd);
        ctx.autoStartCached = is_autostart_installed();
        ctx.cliNoCoreIso = disableCoreIsolation;
        ctx.cliAutoHeal = autoHealOverride;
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
    }

    for (;;) {
        HANDLE request = daemon->request();
        const DWORD wake = hwnd
            ? MsgWaitForMultipleObjectsEx(1, &request, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
            : WaitForSingleObject(request, INFINITE);
        if (wake == WAIT_OBJECT_0 + 1) {
            MSG msg{};
            if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_QUIT) SetEvent(request);
                else {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            continue;
        }
        // Consume this request before attempting restoration so a later
        // maintenance request can still wake us if restoration fails.
        g_stop.store(true);
        ResetEvent(request);
        if (engine.set_paused(true)) break;
    }
    SetEvent(stopWorker.get());

    if (hwnd) {
        engine.set_heal_toast_hwnd(nullptr);
        ctx.healToast.dismiss();
        KillTimer(hwnd, 1);
        Shell_NotifyIconW(NIM_DELETE, &ctx.nid);
        DestroyIcon(ctx.iconGreen);
        DestroyIcon(ctx.iconYellow);
        DestroyIcon(ctx.iconRed);
        DestroyIcon(ctx.iconGray);
        if (IsWindow(hwnd)) DestroyWindow(hwnd);
        g_tray = nullptr;
    }

    if (guardThread.joinable()) guardThread.join();
    compMon.stop();
    return 0;
}
