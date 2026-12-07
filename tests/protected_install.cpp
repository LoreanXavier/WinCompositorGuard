#include "../src/protected_install.h"

#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

namespace install = protected_install;
namespace fs = std::filesystem;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

class Fixture {
public:
    Fixture() {
        GUID id{};
        wchar_t name[40]{};
        check(SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id, name, 40), "fixture name");
        path = fs::temp_directory_path() / name;
        check(fs::create_directory(path), "fixture directory");
    }

    ~Fixture() {
        std::error_code error;
        fs::remove_all(path, error);
    }

    fs::path path;
};

std::string read_bytes(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void permissions_and_definition() {
    const std::wstring sid = L"S-1-5-21-1-2-3-1000";
    check(install::protected_task_security(install::task_security(sid).c_str()),
          "the scheduled user can query the admin-owned task");
    check(!install::protected_task_security(L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GW;;;BU)"),
          "standard users can modify task");
    check(!install::protected_task_security(L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GX;;;BU)"),
          "standard users can execute highest-privilege task on demand");
    check(!install::protected_task_security(L"O:BUG:BAD:P(A;;GA;;;SY)"), "standard user ownership");
    check(!install::protected_task_security(L"O:BAG:BAD:NO_ACCESS_CONTROL"), "null DACL");

    install::Target target(L"", false);
    target.directory = L"C:\\Program Files\\Win & Guard";
    target.image = target.directory + L"\\WinCompositorGuard.exe";
    const auto xml = install::task_definition(target, sid);
    check(xml.find(L"<Command>C:\\Program Files\\Win &amp; Guard\\WinCompositorGuard.exe</Command>") !=
          std::wstring::npos, "task command");
    check(xml.find(L"<WorkingDirectory>C:\\Program Files\\Win &amp; Guard</WorkingDirectory>") !=
          std::wstring::npos, "task working directory");
    check(xml.find(L"<Arguments>--tray --scheduled</Arguments>") != std::wstring::npos, "scheduled arguments");
    check(xml.find(L"<Settings><Enabled>false</Enabled>") != std::wstring::npos, "register disabled before ACL checks");
    check(xml.find(L"<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>") !=
          std::wstring::npos, "interactive elevation");
    const auto user = L"<UserId>" + sid + L"</UserId>";
    auto triggerUser = xml.find(user);
    check(triggerUser != std::wstring::npos && xml.find(user, triggerUser + user.size()) != std::wstring::npos,
          "trigger and principal must use the same token SID");
}

void file_fixtures() {
    const Fixture fixture;
    const auto source = fixture.path / L"release.exe";
    const auto destination = fixture.path / L"staged.tmp";
    const auto sentinel = fixture.path / L"sentinel";
    const auto weakBase = fixture.path / L"unprotected";
    fs::create_directory(weakBase);
    fs::create_directory(weakBase / L"WinCompositorGuard");
    std::ofstream(source, std::ios::binary) << "fixture bytes";
    std::ofstream(sentinel, std::ios::binary) << "untouched";

    check(install::Target(weakBase.native(), true).image.empty(), "writable parent accepted");
    check(!install::Target::valid_image(
              install::open_file(source.native(), GENERIC_READ, FILE_SHARE_READ, 0).get()),
          "user-controlled executable accepted");
    {
        const install::Source pinned(source.native());
        check(static_cast<bool>(pinned.file), "normal source was rejected");
        check(!install::open_file(source.native(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0),
              "pinned source allows a second writer");
        HANDLE output = CreateFileW(destination.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        check(output != INVALID_HANDLE_VALUE, "isolated staging file");
        const install::File staged(output, CloseHandle);
        check(install::copy_bytes(pinned.file.get(), staged.get()), "file copy");
    }
    check(read_bytes(destination) == "fixture bytes", "staging bytes");

    const auto linked = fixture.path / L"linked.exe";
    check(CreateHardLinkW(linked.c_str(), source.c_str(), nullptr), "hard-link fixture");
    check(!install::Source(source.native()).file, "multiply linked source accepted");
    const auto redirect = fixture.path / L"redirect";
    if (CreateSymbolicLinkW(redirect.c_str(), weakBase.c_str(),
                            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        std::vector<install::File> handles;
        check(!install::pin_directory_chain(redirect, handles, false), "reparse directory accepted");
    } else {
        const auto error = GetLastError();
        check(error == ERROR_PRIVILEGE_NOT_HELD || error == ERROR_INVALID_PARAMETER || error == ERROR_ACCESS_DENIED,
              "unexpected error creating optional reparse fixture");
        std::cout << "Directory reparse fixture unavailable (" << error << ")\n";
    }
    check(read_bytes(sentinel) == "untouched", "unexpected write outside staging");
}

void image_replacement_retry() {
    const Fixture fixture;
    const auto staged = fixture.path / L"staged.tmp";
    const auto image = fixture.path / L"installed.exe";
    std::ofstream(image, std::ios::binary) << "old";
    std::ofstream(staged, std::ios::binary) << "new";
    int calls = 0;
    DWORD waited = 0;
    const auto wait = [&](DWORD ms) { waited += ms; };
    const auto move = [&]() -> DWORD {
        if (++calls == 1) return ERROR_ACCESS_DENIED;
        if (calls == 2) return ERROR_SHARING_VIOLATION;
        if (MoveFileExW(staged.c_str(), image.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return ERROR_SUCCESS;
        }
        return GetLastError();
    };
    check(install::publish_staged_image(staged.native(), move, wait) && calls == 3 && waited == 100,
          "transient lock did not retry replacement");
    check(!fs::exists(staged) && read_bytes(image) == "new", "retry did not publish staged bytes");

    for (const DWORD error : {ERROR_USER_MAPPED_FILE, ERROR_INVALID_NAME}) {
        std::ofstream(staged, std::ios::binary) << "discard";
        calls = 0;
        waited = 0;
        check(!install::publish_staged_image(staged.native(), [&] { ++calls; return error; }, wait),
              "failed move reported success");
        const bool retryable = error == ERROR_USER_MAPPED_FILE;
        check(calls == (retryable ? 11 : 1) && waited == (retryable ? 500 : 0),
              "replacement retry did not bound or classify failure");
        check(!fs::exists(staged) && read_bytes(image) == "new", "failed move changed the target or left staging");
    }
}

void registration_rollback() {
    const auto protectedDescriptor = install::task_security(L"S-1-5-21-1-2-3-1000");
    const auto exercise = [&](HRESULT descriptorResult, const wchar_t* descriptor, bool canEnable,
                              bool canDisable, bool canRemove, std::string_view expectedCalls,
                              install::Result expected) {
        std::string calls;
        bool present = true;
        bool enabled = false;
        const auto result = install::finish_task_registration(
            [&] {
                calls += 'v';
                return install::verify_task_security([&](BSTR* sddl) {
                    *sddl = SysAllocString(descriptor);
                    return descriptorResult;
                });
            },
            [&] {
                calls += 'e';
                enabled = true; // Model an ambiguous failure response after a state change.
                return canEnable;
            },
            [&] {
                calls += 'd';
                if (canDisable) enabled = false;
            },
            [&] {
                calls += 'r';
                if (canRemove) present = enabled = false;
                return canRemove;
            });
        check(result == expected && calls == expectedCalls, "unexpected registration or rollback sequence");
        check(present == (result != install::Result::RegistrationFailed), "incorrect task presence after rollback");
        if (result != install::Result::Ready && (canDisable || canRemove || expectedCalls == "vdr")) {
            check(!enabled, "failed registration left a task enabled");
        }
    };
    using install::Result;
    exercise(S_OK, protectedDescriptor.c_str(), true, true, true, "ve", Result::Ready);
    exercise(E_ACCESSDENIED, protectedDescriptor.c_str(), true, true, true, "vdr", Result::RegistrationFailed);
    exercise(S_OK, L"O:BUG:BAD:NO_ACCESS_CONTROL", true, true, true, "vdr", Result::RegistrationFailed);
    exercise(S_OK, protectedDescriptor.c_str(), false, true, true, "vedr", Result::RegistrationFailed);
    exercise(S_OK, protectedDescriptor.c_str(), false, false, true, "vedr", Result::RegistrationFailed);
    exercise(S_OK, protectedDescriptor.c_str(), false, true, false, "vedr", Result::RegistrationCleanupFailed);
    exercise(S_OK, protectedDescriptor.c_str(), false, false, false, "vedr", Result::RegistrationCleanupFailed);
}

struct FakeTasks {
    bool legacyEnabled = true;
    bool legacyPresent = true;
    bool currentPresent = false;
    bool currentEnabled = false;
    bool disableLegacy = true;
    bool removeLegacy = true;

    bool disable(const wchar_t* name) {
        if (std::wstring_view(name) == install::legacyTask) {
            if (!disableLegacy) return false;
            legacyEnabled = false;
        } else {
            currentEnabled = false;
        }
        return true;
    }

    bool remove(const wchar_t* name) {
        if (std::wstring_view(name) == install::legacyTask) {
            check(!legacyEnabled, "legacy task removed before being disabled");
            if (!removeLegacy) return false;
            legacyPresent = false;
        } else {
            check(!currentEnabled, "protected task removed before being disabled");
            currentPresent = false;
        }
        return true;
    }
};

void upgrade_and_retry() {
    check(install::missing_task(HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) &&
          install::missing_task(HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) &&
          !install::missing_task(E_ACCESSDENIED), "only missing tasks should be ignored");
    FakeTasks tasks;
    tasks.disableLegacy = false;
    check(!install::disable_tasks(tasks), "disable failure hidden");
    tasks.disableLegacy = true;
    check(install::disable_tasks(tasks) && !tasks.legacyEnabled, "legacy task remains enabled during shutdown");

    FakeTasks migration{.currentPresent = true, .currentEnabled = true, .disableLegacy = false};
    check(!install::prepare_setup_tasks(migration) && migration.legacyPresent && !migration.currentEnabled,
          "setup must disable both task names and preserve the legacy registration if it cannot disable it");
    migration.disableLegacy = true;
    migration.removeLegacy = false;
    check(!install::prepare_setup_tasks(migration) && !migration.legacyEnabled && migration.legacyPresent,
          "setup must stop when the legacy registration cannot be retired");
    migration.removeLegacy = true;
    check(install::prepare_setup_tasks(migration) && !migration.legacyPresent && migration.currentPresent,
          "queued v1.1.0 startup could still find the legacy registration during handoff");

    int copies = 0;
    int publications = 0;
    bool canCopy = false;
    bool canPublish = false;
    const auto stage = [&] {
        check(!tasks.legacyPresent && !tasks.currentPresent, "task remains registered during replacement");
        ++copies;
        return canCopy;
    };
    const auto publish = [&] {
        ++publications;
        tasks.currentPresent = true;
        tasks.currentEnabled = canPublish;
        return canPublish ? install::Result::Ready : install::Result::RegistrationFailed;
    };
    tasks.removeLegacy = false;
    check(install::replace_task(tasks, stage, publish) == install::Result::RegistrationFailed &&
          copies == 0 && publications == 0, "legacy removal failure did not block staging");
    tasks.removeLegacy = true;
    check(install::replace_task(tasks, stage, publish) == install::Result::CopyFailed &&
          !tasks.legacyPresent && publications == 0, "copy failure published or revived a task");
    canCopy = true;
    check(install::replace_task(tasks, stage, publish) == install::Result::RegistrationFailed &&
          !tasks.legacyPresent && !tasks.currentEnabled, "publication failure revived a task");
    check(install::disable_tasks(tasks), "could not disable a partial registration");
    canPublish = true;
    check(install::replace_task(tasks, stage, publish) == install::Result::Ready &&
          tasks.currentEnabled && !tasks.legacyPresent, "retry did not publish protected task");
    check(install::disable_tasks(tasks) && install::remove_tasks(tasks) && install::remove_tasks(tasks),
          "uninstall and repeated uninstall must succeed");
}

} // namespace

int main() {
    try {
        permissions_and_definition();
        file_fixtures();
        image_replacement_retry();
        registration_rollback();
        upgrade_and_retry();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
