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
#include <bcrypt.h>
#include <winternl.h>
#include <dwmapi.h>
#include <dxgi.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winhttp.h>
#include <winsafer.h>

#include "protected_install.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <charconv>
#include <string_view>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwctype>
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
// WinCompositorGuard v1.1.0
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
inline constexpr const wchar_t* APP_VERSION_W    = L"1.1.0";
inline constexpr const char*    APP_VERSION_A    = "1.1.0";
inline constexpr const wchar_t* MUTEX_NAME       = L"Global\\WinCompositorGuard_SingleInstance_v1";

using UniqueHandle = std::unique_ptr<void, decltype(&CloseHandle)>;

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
constexpr UINT ID_MENU_CHECK_UPDATE    = 2013;
constexpr UINT ID_MENU_RELOAD_CONFIG   = 2014;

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
    const DWORD capacity = static_cast<DWORD>(sizeof(buf) / sizeof(wchar_t));
    const DWORD length = GetModuleFileNameW(nullptr, buf, capacity);
    return length < capacity ? std::wstring(buf, length) : std::wstring{};
}

template <typename T>
static bool query_token(HANDLE token, TOKEN_INFORMATION_CLASS info, T& value) {
    DWORD size = 0;
    return GetTokenInformation(token, info, &value, sizeof(value), &size) != FALSE;
}

static std::vector<BYTE> query_token(HANDLE token, TOKEN_INFORMATION_CLASS info) {
    DWORD size = 0;
    if (GetTokenInformation(token, info, nullptr, 0, &size) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || !size) return {};
    std::vector<BYTE> buffer(size);
    if (!GetTokenInformation(token, info, buffer.data(), size, &size)) return {};
    return buffer;
}

static DWORD token_integrity(HANDLE token) {
    const auto buffer = query_token(token, TokenIntegrityLevel);
    if (buffer.empty()) return 0;
    const auto label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
    const auto sid = label->Label.Sid;
    if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1) return 0;
    return *GetSidSubAuthority(sid, 0);
}

static bool normal_user_token(HANDLE token, HANDLE source) {
    TOKEN_TYPE type{};
    TOKEN_ELEVATION elevation{};
    DWORD uiAccess = 0;
    if (!query_token(token, TokenType, type) || type != TokenPrimary ||
        !query_token(token, TokenElevation, elevation) || elevation.TokenIsElevated ||
        !query_token(token, TokenUIAccess, uiAccess) || uiAccess ||
        token_integrity(token) != SECURITY_MANDATORY_MEDIUM_RID) return false;

    const auto user = query_token(token, TokenUser);
    const auto sourceUser = query_token(source, TokenUser);
    if (user.empty() || sourceUser.empty() ||
        !EqualSid(reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid,
                  reinterpret_cast<const TOKEN_USER*>(sourceUser.data())->User.Sid)) return false;

    const auto groups = query_token(token, TokenGroups);
    if (groups.empty()) return false;
    const auto list = reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    for (DWORD i = 0; i < list->GroupCount; ++i) {
        const auto& group = list->Groups[i];
        if (!(group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) &&
            (IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) ||
             IsWellKnownSid(group.Sid, WinBuiltinPowerUsersSid))) return false;
    }

    // Verify that the primary token can produce local impersonation.
    HANDLE impersonation = nullptr;
    if (!DuplicateToken(token, SecurityImpersonation, &impersonation)) return false;
    const UniqueHandle checkToken(impersonation, CloseHandle);
    SECURITY_IMPERSONATION_LEVEL impersonationLevel{};
    return query_token(checkToken.get(), TokenImpersonationLevel, impersonationLevel) &&
           impersonationLevel == SecurityImpersonation;
}

static UniqueHandle limited_user_token() {
    HANDLE processToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &processToken)) {
        return UniqueHandle(nullptr, CloseHandle);
    }
    const UniqueHandle source(processToken, CloseHandle);

    // A linked token can be identification-only. Derive a normal-user primary token
    // from our own primary token regardless of whether the account has split tokens.
    SAFER_LEVEL_HANDLE level = nullptr;
    if (!SaferCreateLevel(SAFER_SCOPEID_MACHINE, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &level, nullptr)) {
        return UniqueHandle(nullptr, CloseHandle);
    }
    HANDLE saferToken = nullptr;
    const BOOL computed = SaferComputeTokenFromLevel(level, source.get(), &saferToken, 0, nullptr);
    SaferCloseLevel(level);
    const UniqueHandle safer(saferToken, CloseHandle);
    if (!computed || !safer) return UniqueHandle(nullptr, CloseHandle);

    HANDLE strippedToken = nullptr;
    if (!CreateRestrictedToken(safer.get(), DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr,
                               0, nullptr, &strippedToken)) return UniqueHandle(nullptr, CloseHandle);
    const UniqueHandle stripped(strippedToken, CloseHandle);
    HANDLE primaryToken = nullptr;
    constexpr DWORD access = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE |
                             TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    if (!DuplicateTokenEx(stripped.get(), access, nullptr, SecurityImpersonation, TokenPrimary, &primaryToken)) {
        return UniqueHandle(nullptr, CloseHandle);
    }
    UniqueHandle primary(primaryToken, CloseHandle);

    const DWORD integrity = token_integrity(primary.get());
    if (integrity < SECURITY_MANDATORY_MEDIUM_RID) return UniqueHandle(nullptr, CloseHandle);
    if (integrity > SECURITY_MANDATORY_MEDIUM_RID) {
        alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
        DWORD size = sizeof(sid);
        if (!CreateWellKnownSid(WinMediumLabelSid, nullptr, sid, &size)) return UniqueHandle(nullptr, CloseHandle);
        TOKEN_MANDATORY_LABEL label{{sid, SE_GROUP_INTEGRITY}};
        if (!SetTokenInformation(primary.get(), TokenIntegrityLevel, &label, sizeof(label) + size)) {
            return UniqueHandle(nullptr, CloseHandle);
        }
    }
    if (!normal_user_token(primary.get(), source.get())) return UniqueHandle(nullptr, CloseHandle);
    return primary;
}

class ProfileAccess {
public:
    explicit ProfileAccess(UniqueHandle* editorToken = nullptr) {
        // Leave an existing caller's impersonation alone and fail closed.
        HANDLE existing = nullptr;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &existing)) {
            CloseHandle(existing);
            return;
        }
        if (GetLastError() != ERROR_NO_TOKEN) return;
        auto token = limited_user_token();
        if (!token || !ImpersonateLoggedOnUser(token.get())) return;
        active_ = true;
        if (editorToken) *editorToken = std::move(token);
    }
    ProfileAccess(const ProfileAccess&) = delete;
    ProfileAccess& operator=(const ProfileAccess&) = delete;
    ~ProfileAccess() {
        // Never continue privileged work if we fail to leave impersonation.
        if (active_ && !RevertToSelf()) std::terminate();
    }
    explicit operator bool() const { return active_; }
private:
    bool active_ = false;
};

static bool start_as_normal_user(HANDLE token, const std::wstring& image, const std::wstring& args) {
    wchar_t system[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH || image.empty()) return false;
    std::wstring command = L"\"" + image + L"\" " + args;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessWithTokenW(token, 0, image.c_str(), command.data(), 0, nullptr, system,
                                 &startup, &process)) return false;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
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

static std::optional<bool> process_elevation() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return std::nullopt;
    const UniqueHandle token(hToken, CloseHandle);
    TOKEN_ELEVATION elev{};
    if (!query_token(token.get(), TokenElevation, elev)) return std::nullopt;
    return elev.TokenIsElevated != 0;
}

static bool is_running_elevated() {
    return process_elevation().value_or(false);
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

struct GuardConfig {
    bool monitorOnly = false;
    std::atomic<bool> paused{false};
    bool autoHealDwm = true;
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
    double dwmHealCpuThreshold = 88.0;
    double dwmHealHzRatio = 0.35;
    double dwmHealSeconds = 12.0;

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
        L"rustc.exe", L"cargo.exe", L"cl.exe", L"link.exe", L"lld.exe",
        L"lld-link.exe", L"gcc.exe", L"g++.exe", L"clang.exe", L"clang++.exe",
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
    wchar_t path[MAX_PATH]{};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, path))) return {};
    const std::wstring dir = std::wstring(path) + L"\\WinCompositorGuard";
    if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return {};
    return dir + L"\\config.ini";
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

static bool write_default_config_if_missing(const std::wstring& path) {
    if (path.empty()) return false;
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_EXISTS;
    const UniqueHandle file(handle, CloseHandle);
    constexpr char defaults[] =
        "# WinCompositorGuard configuration\n"
        "# Click 'Reload Config' in the tray menu (or restart) after editing.\n\n"
        "isolate_interactive_core = 1\n"
        "prefer_e_core = 0\n"
        "# Set to 'auto' or a hex CPU mask (e.g. 0xC000) to override DWM core selection\n"
        "dwm_core_mask = auto\n"
        "auto_heal_dwm = 1\n"
        "dwm_heal_seconds = 12\n"
        "neutralize_runaway_prio15 = 1\n"
        "enforce_gpu_priorities = 1\n"
        "protect_shell_and_hooks = 1\n"
        "throttle_compilers = 1\n"
        "auto_isolate_cpu_pct = 12\n"
        "auto_isolate_private_mb = 512\n"
        "runaway_thread_cpu_pct = 65\n\n"
        "# Comma-separated process names to never modify (e.g. obs64.exe,ableton.exe)\n"
        "excluded_processes =\n"
        "# Automatically pause core isolation while any of these run (e.g. blender.exe,cinebench.exe)\n"
        "auto_pause_processes =\n"
        "# Editable list of background compilers throttled to IDLE + EcoQoS\n"
        "compiler_processes = rustc.exe,cargo.exe,cl.exe,link.exe,lld.exe,lld-link.exe,gcc.exe,g++.exe,clang.exe,clang++.exe,msbuild.exe,ninja.exe\n"
        "# Editable list of unfocused compute/transcode apps capped to BELOW_NORMAL WDDM GPU priority\n"
        "low_gpu_processes = python.exe,pythonw.exe,ollama.exe,llama-server.exe,ffmpeg.exe,handbrakecli.exe\n"
        "# Extra user apps with global keyboard/mouse hooks to protect from Idle demotion (e.g. discord.exe,autohotkey64.exe)\n"
        "hook_protected_processes =\n";
    DWORD written = 0;
    if (WriteFile(file.get(), defaults, sizeof(defaults) - 1, &written, nullptr) &&
        written == sizeof(defaults) - 1) return true;
    FILE_DISPOSITION_INFO discard{TRUE};
    SetFileInformationByHandle(file.get(), FileDispositionInfo, &discard, sizeof(discard));
    return false;
}

static void parse_config(std::istream& f, GuardConfig& cfg) {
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

static bool load_config_file(GuardConfig& cfg) {
    std::string contents;
    {
        const ProfileAccess profile;
        if (!profile) return false;
        const auto path = get_config_path();
        if (!write_default_config_if_missing(path)) return false;
        const auto config = protected_install::open_file(path, GENERIC_READ, FILE_SHARE_READ, 0);
        if (!config || !protected_install::ordinary_object(config.get(), false)) return false;
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(config.get(), &size) || size.QuadPart < 0 || size.QuadPart > 1024 * 1024) return false;
        contents.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(config.get(), contents.data(), static_cast<DWORD>(contents.size()), &read, nullptr) ||
            read != contents.size()) return false;
    }
    std::istringstream config(std::move(contents));
    parse_config(config, cfg);
    return true;
}

static bool open_user_config() {
    const auto elevated = process_elevation();
    if (!elevated) return false;
    UniqueHandle token(nullptr, CloseHandle);
    std::wstring config;
    {
        const ProfileAccess profile(&token);
        if (!profile) return false;
        config = get_config_path();
        if (!write_default_config_if_missing(config)) return false;
        const auto file = protected_install::open_file(config, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        if (!file || !protected_install::ordinary_object(file.get(), false)) return false;
    }
    if (!*elevated) {
        return reinterpret_cast<INT_PTR>(
            ShellExecuteW(nullptr, L"open", config.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) > 32;
    }
    wchar_t system[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH) return false;
    const std::wstring editor = std::wstring(system) + L"\\notepad.exe";
    return start_as_normal_user(token.get(), editor, L"\"" + config + L"\"");
}

// ---------------------------------------------------------------------------
// Scheduled Task & MMCSS Helpers (Built-in One-Click Install/Uninstall)
// ---------------------------------------------------------------------------

static bool is_autostart_installed() {
    return protected_install::Scheduler{}.protected_enabled();
}

static bool scheduled_start_allowed() {
    const protected_install::Target target(protected_install::program_files(), false);
    const auto self = get_self_exe_path();
    if (target.image.empty() || CompareStringOrdinal(target.image.c_str(), -1, self.c_str(), -1, TRUE) != CSTR_EQUAL) {
        return false;
    }
    const auto image = target.open_image();
    return protected_install::Target::valid_image(image.get()) &&
           is_autostart_installed();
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

enum class MaintenanceAccess { Ready = 0, NoShutdownChannel = 2, UncleanShutdown = 3, Unavailable = 4, TaskDisableFailed = 9 };

struct LifecycleNames {
    const wchar_t* maintenance = L"Global\\WinCompositorGuard_Maintenance_v2";
    const wchar_t* publication = L"Global\\WinCompositorGuard_Publication_v2";
    const wchar_t* daemon = MUTEX_NAME; // Also held by legacy releases through v1.1.0.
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

static bool request_legacy_tray_shutdown() {
    const HWND window = FindWindowW(TRAY_WND_CLASS, APP_NAME);
    DWORD pid = 0;
    if (!window || !GetWindowThreadProcessId(window, &pid) || pid == GetCurrentProcessId()) return false;
    const UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid), CloseHandle);
    HANDLE rawToken = nullptr;
    if (!process || !OpenProcessToken(process.get(), TOKEN_QUERY, &rawToken)) return false;
    const UniqueHandle token(rawToken, CloseHandle);
    TOKEN_ELEVATION elevation{};
    if (!query_token(token.get(), TokenElevation, elevation) || !elevation.TokenIsElevated ||
        token_integrity(token.get()) < SECURITY_MANDATORY_HIGH_RID) return false;
    const auto sid = protected_install::current_user_sid();
    const auto user = query_token(token.get(), TokenUser);
    if (sid.empty() || user.empty()) return false;
    PSID rawSid = nullptr;
    if (!ConvertStringSidToSidW(sid.c_str(), &rawSid)) return false;
    const protected_install::Local ownSid(rawSid, LocalFree);
    if (!EqualSid(ownSid.get(), reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid)) return false;
    wchar_t image[MAX_PATH]{};
    DWORD length = MAX_PATH;
    if (!QueryFullProcessImageNameW(process.get(), 0, image, &length) ||
        CompareStringOrdinal(std::filesystem::path(image).filename().c_str(), -1,
                             protected_install::executable, -1, TRUE) != CSTR_EQUAL) return false;
    DWORD currentPid = 0;
    return GetWindowThreadProcessId(window, &currentPid) && currentPid == pid &&
           WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT && PostMessageW(window, WM_CLOSE, 0, 0);
}

// Keep maintenance serialized through shutdown and task/file changes. Startup
// takes the same gate, but daemon teardown only takes the publication mutex.
template <class Prepare = bool (*)()>
static MaintenanceAccess acquire_daemon_for_maintenance(
        NamedMutex& maintenance, NamedMutex& daemon, const LifecycleNames& names = {},
        DWORD timeoutMs = MAINTENANCE_WAIT_MS, Prepare prepare = [] { return true; }) {
    const auto started = GetTickCount64();
    const auto remaining = [&] {
        const auto elapsed = GetTickCount64() - started;
        return elapsed >= timeoutMs ? 0 : timeoutMs - static_cast<DWORD>(elapsed);
    };
    const DWORD gate = maintenance.acquire(timeoutMs);
    if (gate == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
    if (gate != WAIT_OBJECT_0) return MaintenanceAccess::Unavailable;
    if (!prepare()) return MaintenanceAccess::TaskDisableFailed;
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

            // Legacy tray builds can restore affinity on WM_CLOSE. The window
            // is only a way to request shutdown; the daemon mutex confirms it.
            if (std::wcscmp(names.daemon, MUTEX_NAME) != 0 || !request_legacy_tray_shutdown()) {
                return MaintenanceAccess::NoShutdownChannel;
            }
        } else if (!SetEvent(request.get())) {
            return MaintenanceAccess::Unavailable;
        }
    }
    const DWORD result = daemon.acquire(remaining());
    if (result == WAIT_OBJECT_0) return MaintenanceAccess::Ready;
    if (result == WAIT_ABANDONED) return MaintenanceAccess::UncleanShutdown;
    return MaintenanceAccess::Unavailable;
}

static protected_install::Result install_autostart_task(const protected_install::Scheduler& scheduler,
                                                       const protected_install::Source& source) {
    std::optional<protected_install::Target> target;
    return protected_install::replace_task(scheduler,
        [&] {
            target.emplace(protected_install::program_files(), true);
            return protected_install::stage_image(source, *target);
        },
        [&] { return scheduler.register_task(*target, protected_install::current_user_sid()); });
}

static const wchar_t* set_tray_autostart(bool enabled, const LifecycleNames& names = {},
                                       bool (*taskExists)() = is_autostart_installed) {
    NamedMutex maintenance(names.maintenance);
    // This thread also handles shutdown. Never wait for a caller waiting for the daemon.
    if (maintenance.acquire(0) != WAIT_OBJECT_0) {
        return L"Another maintenance operation is active or did not finish. Retry Start with Windows.";
    }
    if (enabled && taskExists()) return nullptr;
    const protected_install::Scheduler scheduler;
    if (!protected_install::disable_tasks(scheduler)) {
        return L"Could not disable the existing logon tasks. Check Task Scheduler and retry.";
    }
    if (enabled) {
        const protected_install::Source source(get_self_exe_path());
        const auto result = install_autostart_task(scheduler, source);
        if (result == protected_install::Result::RegistrationCleanupFailed) {
            return L"Could not remove the failed logon task. Check WinCompositorGuard Protected in Task Scheduler.";
        }
        if (result != protected_install::Result::Ready) {
            return L"Could not enable Start with Windows. Check Task Scheduler and the Program Files install folder.";
        }
    } else if (!protected_install::remove_tasks(scheduler)) {
        return L"Could not remove the WinCompositorGuard logon tasks. Check Task Scheduler and retry.";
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

struct DwmCpu {
    DwmThread hotThread;
    double hotThreadPct = 0.0;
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
        if (pct > cpu.hotThreadPct) cpu = {{dwm_identity(*after), tid, thread.creationTime}, pct};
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
                autoPaused_ = true;
                autoPauseProcName_ = activeAutoPauseApp;
                cfg_.paused.store(true);
                dwmStall_.reset();
                log("AUTO-PAUSE: Detected " + wide_to_utf8(activeAutoPauseApp) + " -> pausing enforcement.");
            }
            if (autoPaused_ && restore_owned_affinities_unlocked() && activeAutoPauseApp.empty()) {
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

    void observe_dwm(const DwmCpu& cpu, const CompositorStats& comp, double startMs, double endMs) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!elevated_ || cfg_.monitorOnly || cfg_.paused.load() || !cfg_.autoHealDwm ||
            shutdown_pending() || startMs <= observeDwmAfterMs_) {
            dwmStall_.reset();
            return;
        }

        const double refHz = (comp.dwmTargetHz > 30.0)
            ? comp.dwmTargetHz
            : ((comp.primaryDisplayHz > 30) ? static_cast<double>(comp.primaryDisplayHz) : comp.vblankHz);
        const bool unhealthy = comp.valid && comp.dwmHz > 0.0 && refHz > 30.0 &&
            cpu.hotThreadPct >= cfg_.dwmHealCpuThreshold && comp.dwmHz / refHz < cfg_.dwmHealHzRatio;

        if (dwmStall_.observe(cpu.hotThread, unhealthy, startMs, endMs, qpc_now_ms(), cfg_.dwmHealSeconds)) {
            log("AUTO-HEAL: DWM stalled (" + std::to_string((int)comp.dwmHz) + "Hz / " +
                std::to_string((int)refHz) + "Hz, hot thread " + std::to_string(cpu.hotThread.tid) +
                " at " + std::to_string((int)cpu.hotThreadPct) + "%). Checking recovery target...");
            dwmStall_.reset();
            restart_dwm_unlocked(&cpu.hotThread, endMs);
        }
    }

    DwmRestart restart_dwm_cleanly() {
        std::lock_guard<std::mutex> lk(mu_);
        dwmStall_.reset();
        const auto result = restart_dwm_unlocked();
        observeDwmAfterMs_ = qpc_now_ms();
        return result;
    }

    bool set_paused(bool paused) {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_.paused.store(true);
        dwmStall_.reset();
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
        if (!load_config_file(fresh)) return false;
        if (cliNoCoreIso) fresh.isolateInteractiveCore = false;
        if (cliAutoHeal) fresh.autoHealDwm = *cliAutoHeal;

        CpuTopology freshTopo = detect_cpu_topology(fresh.preferECore);
        apply_topology_override(freshTopo, fresh.customDwmCoreMask);

        std::lock_guard<std::mutex> lk(mu_);
        if (shutdown_pending()) return false;
        // Core selection, exclusions, and auto-pause rules can all change which
        // processes own an enforced mask. Keep enforcement paused on failure.
        if (!restore_owned_affinities_unlocked()) {
            cfg_.paused.store(true);
            userPaused_ = true;
            autoPaused_ = false;
            autoPauseProcName_.clear();
            dwmStall_.reset();
            log("Could not restore every owned affinity mask. Enforcement remains paused.");
            return false;
        }
        cfg_.autoHealDwm = fresh.autoHealDwm;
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
// Manual Update Check & User-Confirmed SHA256-Verified Install
// (Zero background network traffic; only runs when user clicks Check for Updates)
// ---------------------------------------------------------------------------

struct HttpCloser {
    void operator()(HINTERNET handle) const { WinHttpCloseHandle(handle); }
};

template <class Sink>
static bool http_get(const std::wstring& url, size_t maxBytes, Sink consume) {
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) return false;

    const std::unique_ptr<void, HttpCloser> session(WinHttpOpen(L"WinCompositorGuard/1.1",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) return false;
    const std::unique_ptr<void, HttpCloser> connection(WinHttpConnect(session.get(), host, uc.nPort, 0));
    if (!connection) return false;
    const std::unique_ptr<void, HttpCloser> request(WinHttpOpenRequest(connection.get(), L"GET", path,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request) return false;
    DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect)) ||
        !WinHttpSetTimeouts(request.get(), 15000, 15000, 15000, 15000) ||
        !WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.get(), nullptr)) return false;

    DWORD status = 0, size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) ||
        status != 200) return false;

    char chunk[32 * 1024];
    size_t total = 0;
    for (;;) {
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), chunk, sizeof(chunk), &read)) return false;
        if (read == 0) return total != 0;
        total += read;
        if (total > maxBytes || !consume(chunk, read)) return false;
    }
}

static bool http_get_text(const std::wstring& url, std::string& text) {
    return http_get(url, 512 * 1024, [&](const char* chunk, DWORD read) {
        text.append(chunk, read);
        return true;
    });
}

static std::string compute_file_sha256_hex(HANDLE file) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string hexOut;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD objLen = 0, cbData = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbData, 0) == 0 && objLen > 0) {
            std::vector<UCHAR> hashObj(objLen);
            if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0) == 0) {
                std::vector<UCHAR> buf(32768);
                DWORD read = 0;
                bool ok = true;
                for (;;) {
                    if (!ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
                        ok = false;
                        break;
                    }
                    if (read == 0) break;
                    if (BCryptHashData(hHash, buf.data(), read, 0) != 0) { ok = false; break; }
                }
                UCHAR digest[32]{};
                if (ok && BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    hexOut.reserve(64);
                    for (UCHAR b : digest) {
                        hexOut.push_back(kHex[b >> 4]);
                        hexOut.push_back(kHex[b & 0xF]);
                    }
                }
                BCryptDestroyHash(hHash);
            }
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return hexOut;
}

static std::string extract_sha256_for_filename(const std::string& sumsText, const std::string& filename) {
    std::istringstream lines(sumsText);
    std::string line, digest;
    while (std::getline(lines, line)) {
        const auto first = line.find_first_not_of(" \t\r");
        const auto last = line.find_last_not_of(" \t\r");
        if (first == std::string::npos) continue;
        const auto separator = line.find_first_of(" \t", first);
        if (separator == std::string::npos || separator - first != 64) continue;
        auto name = line.find_first_not_of(" \t", separator);
        if (name == std::string::npos || name > last) continue;
        if (line[name] == '*') ++name;
        if (name > last || line.compare(name, last - name + 1, filename) != 0) continue;

        auto candidate = line.substr(first, 64);
        for (char& ch : candidate) {
            if (ch >= 'A' && ch <= 'F') ch = static_cast<char>(ch - 'A' + 'a');
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return {};
        }
        if (!digest.empty()) return {};
        digest = std::move(candidate);
    }
    return digest;
}

static std::optional<std::array<int, 3>> parse_release_version(std::string_view tag) {
    if (!tag.empty() && (tag.front() == 'v' || tag.front() == 'V')) tag.remove_prefix(1);
    std::array<int, 3> version{};
    for (size_t i = 0; i < version.size(); ++i) {
        const auto dot = tag.find('.');
        if (tag.empty() || (tag.front() < '0' || tag.front() > '9') ||
            (dot == std::string_view::npos) != (i == version.size() - 1)) return std::nullopt;
        const auto component = tag.substr(0, dot);
        const auto last = component.data() + component.size();
        const auto [end, error] = std::from_chars(component.data(), last, version[i]);
        if (error != std::errc{} || end != last) return std::nullopt;
        if (dot != std::string_view::npos) tag.remove_prefix(dot + 1);
    }
    return version;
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

static std::string extract_asset_download_url(const std::string& apiJson, const std::string& assetName) {
    size_t assetsPos = apiJson.find("\"assets\"");
    if (assetsPos == std::string::npos) return {};
    std::string nameNeedle = "\"name\"";
    size_t pos = assetsPos;
    while (true) {
        size_t p = apiJson.find(nameNeedle, pos);
        if (p == std::string::npos) return {};
        std::string found = extract_json_string(apiJson, "name", p);
        if (found == assetName) {
            return extract_json_string(apiJson, "browser_download_url", p);
        }
        pos = p + nameNeedle.size();
    }
}

static bool is_release_asset(const std::string& url, const std::string& tag, const char* filename) {
    return url == "https://github.com/" + wide_to_utf8(GITHUB_REPO_W) + "/releases/download/" + tag + "/" + filename;
}

enum class CheckResult { UpToDate, UpdateAvailable, Failed };

struct ReleaseInfo {
    std::string tag;
    std::string exeUrl;
    std::string sumsUrl;

    bool can_install() const {
        constexpr std::array legacyVersion{1, 1, 0};
        const auto version = parse_release_version(tag);
        return version && *version > legacyVersion &&
               is_release_asset(exeUrl, tag, "WinCompositorGuard.exe") &&
               is_release_asset(sumsUrl, tag, "SHA256SUMS.txt");
    }
};

static CheckResult check_latest_release(ReleaseInfo& out) {
    out = {};
    std::string apiJson;
    std::wstring apiUrl = std::wstring(L"https://api.github.com/repos/") + GITHUB_REPO_W + L"/releases/latest";
    if (!http_get_text(apiUrl, apiJson)) return CheckResult::Failed;
    out.tag = extract_json_string(apiJson, "tag_name");
    const auto version = parse_release_version(out.tag);
    const auto installed = parse_release_version(APP_VERSION_A);
    if (!version || !installed) return CheckResult::Failed;
    out.exeUrl = extract_asset_download_url(apiJson, "WinCompositorGuard.exe");
    out.sumsUrl = extract_asset_download_url(apiJson, "SHA256SUMS.txt");
    return *version > *installed ? CheckResult::UpdateAvailable : CheckResult::UpToDate;
}

struct ChildExit {
    std::optional<DWORD> code;
    DWORD error = ERROR_SUCCESS;
};

static ChildExit launch_and_wait(const std::wstring& image, const wchar_t* args, const wchar_t* verb);

static std::filesystem::path update_temp_directory() {
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (!length || length >= MAX_PATH) return {};
    const std::filesystem::path path(temp);
    return path.has_filename() ? path : path.parent_path();
}

static bool start_update_checker() {
    const protected_install::Source self(get_self_exe_path());
    if (!self.file) return false;
    const auto expected = compute_file_sha256_hex(self.file.get());
    if (expected.empty()) return false;
    std::vector<protected_install::File> parents;
    UniqueHandle token(nullptr, CloseHandle);
    UniqueHandle helper(nullptr, CloseHandle);
    std::wstring path;
    {
        const ProfileAccess profile(&token);
        if (!profile) return false;
        const auto directory = update_temp_directory();
        if (!protected_install::pin_directory_chain(directory, parents, false)) return false;
        // A separate image lets the original daemon exit and the installer
        // replace it while the normal-user checker waits for setup to finish.
        path = (directory / L"WinCompositorGuard-update-helper.exe").native();
        if (!DeleteFileW(path.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        const auto raw = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw == INVALID_HANDLE_VALUE) return false;
        {
            const UniqueHandle copy(raw, CloseHandle);
            if (!protected_install::copy_bytes(self.file.get(), copy.get())) return false;
        }
        helper = protected_install::open_file(path, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_SEQUENTIAL_SCAN);
        if (!helper || !protected_install::ordinary_object(helper.get(), false) ||
            compute_file_sha256_hex(helper.get()) != expected) return false;
    }
    // The helper and every profile-dependent action it takes use the limited token.
    return start_as_normal_user(token.get(), path, L"--check-for-updates");
}

struct UpdateDownload {
    std::vector<protected_install::File> parents;
    std::wstring path;

    ~UpdateDownload() {
        if (!path.empty()) DeleteFileW(path.c_str());
    }

    bool fetch(const std::wstring& url) {
        const auto directory = update_temp_directory();
        if (!protected_install::pin_directory_chain(directory, parents, false)) return false;
        GUID id{};
        wchar_t name[40]{};
        if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, name, 40)) return false;
        auto candidate = (directory / (std::wstring(L"WinCompositorGuard-update-") + name + L".exe")).native();
        const auto raw = CreateFileW(candidate.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw == INVALID_HANDLE_VALUE) return false;
        const UniqueHandle file(raw, CloseHandle);
        path = std::move(candidate);
        return http_get(url, 25 * 1024 * 1024, [&](const char* chunk, DWORD read) {
            DWORD written = 0;
            return WriteFile(file.get(), chunk, read, &written, nullptr) && written == read;
        });
    }
};

static void run_manual_update_flow() {
    // This process survives the daemon handoff and owns the download until setup exits.
    NamedMutex updater(L"Local\\WinCompositorGuard_ManualUpdate");
    const auto lock = updater.acquire(0);
    if (lock != WAIT_OBJECT_0 && lock != WAIT_ABANDONED) {
        MessageBoxW(nullptr, L"An update check is already in progress.", APP_NAME, MB_OK | MB_ICONINFORMATION);
        return;
    }

    ReleaseInfo rel{};
    switch (check_latest_release(rel)) {
        case CheckResult::UpToDate: {
            const auto message = L"Already on the latest version (v" + std::wstring(APP_VERSION_W) + L").";
            MessageBoxW(nullptr, message.c_str(), APP_NAME, MB_OK | MB_ICONINFORMATION);
            return;
        }
        case CheckResult::Failed:
            MessageBoxW(nullptr, L"Could not check the latest release on GitHub.", APP_NAME, MB_OK | MB_ICONWARNING);
            return;
        case CheckResult::UpdateAvailable:
            break;
    }

    const auto open_releases = [] {
        const auto url = L"https://github.com/" + std::wstring(GITHUB_REPO_W) + L"/releases/latest";
        ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    };
    const auto message = L"A newer release (" + utf8_to_wide(rel.tag) +
        L") is available (installed: v" + APP_VERSION_W + L").\n\n";
    if (!rel.can_install()) {
        if (MessageBoxW(nullptr, (message + L"Open the GitHub Releases page in your browser?").c_str(),
                        APP_NAME, MB_YESNO | MB_ICONINFORMATION) == IDYES) open_releases();
        return;
    }

    const int choice = MessageBoxW(nullptr, (message +
        L"Yes: Download, verify SHA256, and request administrator approval to install\n"
        L"No: Open the GitHub Releases page in your browser\n"
        L"Cancel: Close").c_str(), APP_NAME, MB_YESNOCANCEL | MB_ICONINFORMATION);
    if (choice == IDNO) open_releases();
    if (choice != IDYES) return;

    std::string sums;
    if (!http_get_text(utf8_to_wide(rel.sumsUrl), sums)) {
        MessageBoxW(nullptr, L"Could not download SHA256SUMS.txt. Update aborted.", APP_NAME, MB_OK | MB_ICONERROR);
        return;
    }
    const auto expected = extract_sha256_for_filename(sums, "WinCompositorGuard.exe");
    if (expected.empty()) {
        MessageBoxW(nullptr, L"SHA256SUMS.txt must contain one valid digest for WinCompositorGuard.exe.",
                    APP_NAME, MB_OK | MB_ICONERROR);
        return;
    }

    UpdateDownload download;
    if (!download.fetch(utf8_to_wide(rel.exeUrl))) {
        MessageBoxW(nullptr, L"Could not stage the new release. Update aborted.", APP_NAME, MB_OK | MB_ICONERROR);
        return;
    }
    const protected_install::Source source(download.path);
    if (!source.file || compute_file_sha256_hex(source.file.get()) != expected) {
        MessageBoxW(nullptr, L"SHA256 verification failed. Update aborted.", APP_NAME, MB_OK | MB_ICONERROR);
        return;
    }

    // The verified image and its ancestors stay pinned across the UAC prompt
    // and until the elevated one-shot installer exits.
    const auto result = launch_and_wait(download.path, L"--install", L"runas");
    if (!result.code) {
        if (result.error != ERROR_CANCELLED) {
            MessageBoxW(nullptr, L"Could not run the verified installer.", APP_NAME, MB_OK | MB_ICONERROR);
        }
    } else if (*result.code != 0) {
        const auto error = L"Setup exited with code " + std::to_wstring(*result.code) +
            L". See Updates in the README for recovery steps.";
        MessageBoxW(nullptr, error.c_str(), APP_NAME, MB_OK | MB_ICONERROR);
    }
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
                    if (!open_user_config()) {
                        MessageBoxW(hwnd, L"Could not open the configuration in a normal-user editor.",
                                    APP_NAME, MB_OK | MB_ICONWARNING);
                    }
                    break;
                }
                case ID_MENU_RELOAD_CONFIG: {
                    if (!g_tray->engine->reload_config(g_tray->cliNoCoreIso, g_tray->cliAutoHeal)) {
                        MessageBoxW(hwnd, L"Could not reload config.ini. Check the file and try again.",
                                    APP_NAME, MB_OK | MB_ICONWARNING);
                    }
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
                    g_tray->engine->restart_dwm_cleanly();
                    break;
                }
                case ID_MENU_CHECK_UPDATE: {
                    if (!start_update_checker()) {
                        MessageBoxW(hwnd, L"Could not open the update checker as a normal user.",
                                    APP_NAME, MB_OK | MB_ICONWARNING);
                    }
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
        << "  --install            Copy to Program Files, register zero-UAC logon task, fix MMCSS, and start\n"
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
constexpr DWORD TASK_REGISTRATION_CLEANUP_FAILED = 10;

static ChildExit launch_and_wait(const std::wstring& image, const wchar_t* args, const wchar_t* verb) {
    wchar_t system[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH) return {std::nullopt, ERROR_PATH_NOT_FOUND};
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = verb;
    launch.lpFile = image.c_str();
    launch.lpParameters = args;
    launch.lpDirectory = system;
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
            std::cerr << "Could not stage an executable in the protected Program Files install folder. "
                         "Check the source and install folder permissions, then retry.\n";
            break;
        case static_cast<DWORD>(MaintenanceAccess::TaskDisableFailed):
            std::cerr << "Could not disable the existing logon tasks or retire the legacy registration. "
                         "Check Task Scheduler and retry.\n";
            break;
        case TASK_REGISTRATION_FAILED:
            std::cerr << "Could not register the WinCompositorGuard logon task. "
                         "Check Task Scheduler and retry.\n";
            break;
        case TASK_REGISTRATION_CLEANUP_FAILED:
            std::cerr << "Could not remove the failed logon task. "
                         "Check WinCompositorGuard Protected in Task Scheduler.\n";
            break;
        case INSTALLED_START_FAILED:
            std::cerr << "The logon task was registered, but Task Scheduler did not accept the launch request. "
                         "Try starting WinCompositorGuard Protected in Task Scheduler.\n";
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

static DWORD run_setup(OneShot command, const protected_install::Source* source) {
    const LifecycleNames names;
    NamedMutex maintenance(names.maintenance);
    NamedMutex daemon(names.daemon);
    const protected_install::Scheduler scheduler;
    const auto access = acquire_daemon_for_maintenance(maintenance, daemon, names, MAINTENANCE_WAIT_MS,
        [&] { return protected_install::prepare_setup_tasks(scheduler); });
    if (access != MaintenanceAccess::Ready) return static_cast<DWORD>(access);
    if (command == OneShot::Uninstall) return protected_install::remove_tasks(scheduler) ? 0 : 1;

    const auto installed = install_autostart_task(scheduler, *source);
    if (installed == protected_install::Result::CopyFailed) return INSTALL_COPY_FAILED;
    if (installed == protected_install::Result::RegistrationCleanupFailed) return TASK_REGISTRATION_CLEANUP_FAILED;
    if (installed != protected_install::Result::Ready) return TASK_REGISTRATION_FAILED;
    if (read_mmcss_responsiveness() == 0) fix_mmcss_responsiveness();

    // A scheduled start takes the same gate and checks the protected registration.
    return scheduler.start() ? 0 : INSTALLED_START_FAILED;
}

// ---------------------------------------------------------------------------
// Entry Point (Windows GUI Subsystem: zero console flash!)
// ---------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR commandTail, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    if (argc == 2 && std::wcscmp(argv[1], L"--check-for-updates") == 0) {
        LocalFree(argv);
        const auto elevated = process_elevation();
        if (!elevated || *elevated) return 1;
        run_manual_update_flow();
        return 0;
    }

    GuardConfig cfg{};

    bool silentMode = false;
    bool onceMode = false;
    bool installMode = false;
    bool uninstallMode = false;
    bool healNowMode = false;
    bool helpMode = false;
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
        else if (a == L"--help" || a == L"-h" || a == L"/?") helpMode = true;
    }
    if (argv) LocalFree(argv);

    if (helpMode) {
        attach_or_alloc_console(true);
        print_help();
        return 0;
    }

    bool elevated = is_running_elevated();

    OneShot command = OneShot::None;
    if (uninstallMode) command = OneShot::Uninstall;
    else if (installMode) command = OneShot::Install;
    else if (healNowMode) command = OneShot::Heal;

    if (scheduledStart && (!elevated || command != OneShot::None || cfg.monitorOnly)) return 1;

    // Keep the source image and its path pinned through consent and the install.
    std::optional<protected_install::Source> source;
    if (command == OneShot::Install) {
        source.emplace(get_self_exe_path());
        if (!source->file) return report_one_shot(command, INSTALL_COPY_FAILED);
    }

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
        return report_one_shot(command, run_setup(command, source ? &*source : nullptr));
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
        const auto started = daemon->start(scheduledStart ? scheduled_start_allowed : nullptr);
        if (started != DaemonStart::Ready) return started == DaemonStart::Failed ? 1 : 0;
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
        ctx.shutdownRequest = daemon->request();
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
