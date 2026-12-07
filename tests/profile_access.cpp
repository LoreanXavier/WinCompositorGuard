#include "../src/main.cpp"

#include <stdexcept>
#include <string_view>

namespace {

namespace fs = std::filesystem;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(std::string(message) + " (Win32 " +
                                             std::to_string(GetLastError()) + ")");
}

UniqueHandle thread_token() {
    HANDLE token = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        check(GetLastError() == ERROR_NO_TOKEN, "could not query the thread token");
    }
    return UniqueHandle(token, CloseHandle);
}

void check_normal_user(HANDLE token, HANDLE source) {
    TOKEN_ELEVATION elevation{};
    check(query_token(token, TokenElevation, elevation) && !elevation.TokenIsElevated, "token is elevated");
    check(token_integrity(token) == SECURITY_MANDATORY_MEDIUM_RID, "token integrity is outside normal-user level");
    const auto user = query_token(token, TokenUser);
    const auto original = query_token(source, TokenUser);
    check(!user.empty() && !original.empty() &&
          EqualSid(reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid,
                   reinterpret_cast<const TOKEN_USER*>(original.data())->User.Sid), "token user changed");

    const auto privileges = query_token(token, TokenPrivileges);
    check(!privileges.empty(), "could not read token privileges");
    const auto list = reinterpret_cast<const TOKEN_PRIVILEGES*>(privileges.data());
    LUID traverse{};
    check(LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &traverse), "could not get traversal privilege");
    for (DWORD i = 0; i < list->PrivilegeCount; ++i) {
        const auto& entry = list->Privileges[i];
        check(entry.Luid.LowPart == traverse.LowPart && entry.Luid.HighPart == traverse.HighPart,
              "token retains a privilege other than traversal");
    }

    const auto groups = query_token(token, TokenGroups);
    check(!groups.empty(), "could not read token groups");
    const auto groupList = reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    for (DWORD i = 0; i < groupList->GroupCount; ++i) {
        const auto& group = groupList->Groups[i];
        check((group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) ||
              (!IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) &&
               !IsWellKnownSid(group.Sid, WinBuiltinPowerUsersSid)), "token retains a privileged group");
    }
}

struct Fixture {
    fs::path directory;
    ~Fixture() {
        std::error_code error;
        fs::remove_all(directory, error);
    }
};

void test_profile_access() {
    HANDLE original = nullptr;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &original), "could not open process token");
    const UniqueHandle source(original, CloseHandle);
    check(!thread_token(), "test started impersonating");
    GUID id{};
    wchar_t name[40]{};
    check(SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id, name, 40), "could not name test directory");
    const Fixture fixture{fs::temp_directory_path() / name};
    const auto configPath = (fixture.directory / L"config.ini").native();
    UniqueHandle primary(nullptr, CloseHandle);
    struct Unwind {};
    try {
        const ProfileAccess profile(&primary);
        check(profile && primary, "could not impersonate a normal user");
        TOKEN_TYPE type{};
        check(query_token(primary.get(), TokenType, type) && type == TokenPrimary,
              "editor token is not primary");
        check_normal_user(primary.get(), source.get());

        const auto thread = thread_token();
        SECURITY_IMPERSONATION_LEVEL level{};
        check(thread && query_token(thread.get(), TokenType, type) && type == TokenImpersonation &&
              query_token(thread.get(), TokenImpersonationLevel, level) && level == SecurityImpersonation,
              "thread token cannot impersonate for file access");
        check_normal_user(thread.get(), source.get());
        {
            const ProfileAccess nested;
            check(!nested, "nested access replaced active impersonation");
        }
        check(thread_token() != nullptr, "nested failure reverted the caller's impersonation");

        check(CreateDirectoryW(fixture.directory.c_str(), nullptr), "could not create fixture as normal user");
        check(write_default_config_if_missing(configPath) && write_default_config_if_missing(configPath),
              "could not create or reopen fixture config as normal user");
        const auto config = protected_install::open_file(configPath, GENERIC_READ, FILE_SHARE_READ, 0);
        check(config && protected_install::ordinary_object(config.get(), false), "could not open fixture config");
        char bytes[2048]{};
        DWORD read = 0;
        check(ReadFile(config.get(), bytes, sizeof(bytes), &read, nullptr) &&
              std::string_view(bytes, read).ends_with("hook_protected_processes =\n"),
              "could not read full fixture config as normal user");
        GuardConfig defaults;
        std::istringstream input{std::string(bytes, read)};
        parse_config(input, defaults);
        check(defaults.compilerThrottleProcs.contains(L"cl.exe") && defaults.lowGpuPrioProcs.contains(L"ffmpeg.exe") &&
              defaults.hookProtectedProcs.contains(L"explorer.exe") && defaults.autoPauseProcs.empty(),
              "generated defaults lost an editable list or core shell protection");

        const auto download = (fixture.directory / L"download.bin").native();
        {
            const auto file = CreateFileW(download.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                          FILE_ATTRIBUTE_NORMAL, nullptr);
            check(file != INVALID_HANDLE_VALUE, "could not create isolated checksum fixture");
            const UniqueHandle writer(file, CloseHandle);
            DWORD written = 0;
            check(WriteFile(writer.get(), "abc", 3, &written, nullptr) && written == 3,
                  "could not write isolated checksum fixture");
        }
        const protected_install::Source image(download);
        check(image.file && compute_file_sha256_hex(image.file.get()) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              "could not verify SHA256 through the pinned download handle");
        throw Unwind{};
    } catch (const Unwind&) {
        check(!thread_token(), "profile access did not revert on unwind");
    }
}

void test_config_compatibility() {
    GuardConfig config;
    std::istringstream input(
        "auto_pause_processes = Blender.exe, Cinebench.exe\n"
        "compiler_processes =\n"
        "low_gpu_processes = Compute.exe\n"
        "extra_low_gpu_processes = LegacyCompute.exe\n"
        "hook_protected_processes = InputHook.exe\n"
        "extra_hook_protected = LegacyHook.exe\n"
        "dwm_core_mask = 0xC0\n");
    parse_config(input, config);
    check(config.autoPauseProcs.contains(L"blender.exe") && config.autoPauseProcs.contains(L"cinebench.exe") &&
          config.compilerThrottleProcs.empty() && config.customDwmCoreMask == 0xC0,
          "editable options were not applied");
    check(config.lowGpuPrioProcs.size() == 2 && config.lowGpuPrioProcs.contains(L"compute.exe") &&
          config.lowGpuPrioProcs.contains(L"legacycompute.exe"), "legacy low GPU entry lost during upgrade");
    check(config.hookProtectedProcs.contains(L"inputhook.exe") && config.hookProtectedProcs.contains(L"legacyhook.exe") &&
          config.hookProtectedProcs.contains(L"explorer.exe"), "hook settings lost legacy or protected entries");
}

void test_update_metadata() {
    const std::string repo = "https://github.com/LoreanXavier/WinCompositorGuard/releases/download/";
    const auto release = [&](const std::string& tag) {
        const auto base = repo + tag + "/";
        return ReleaseInfo{tag, base + "WinCompositorGuard.exe", base + "SHA256SUMS.txt"};
    };
    check(!release("v1.0.2").can_install() && !release("v1.1.0").can_install() &&
          !release("v1.1.1-rc.1").can_install() && release("v1.1.1").can_install(),
          "direct update accepted a legacy or malformed release, or rejected a newer stable release");
    auto info = release("v1.1.1");
    info.sumsUrl = release("v1.2.0").sumsUrl;
    check(!info.can_install(), "direct update accepted a checksum from another release");
    const std::string digest(64, 'A');
    const auto entry = digest + " *WinCompositorGuard.exe\r\n";
    check(extract_sha256_for_filename(entry, "WinCompositorGuard.exe") == std::string(64, 'a'),
          "could not parse the exact checksum entry");
    check(extract_sha256_for_filename(entry + entry, "WinCompositorGuard.exe").empty() &&
          extract_sha256_for_filename(digest + " WinCompositorGuard.exe.other\n", "WinCompositorGuard.exe").empty(),
          "direct update accepted duplicate or inexact checksum entries");
}

} // namespace

int main() {
    try {
        test_profile_access();
        test_config_compatibility();
        test_update_metadata();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
