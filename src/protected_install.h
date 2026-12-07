#pragma once

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <taskschd.h>

#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace protected_install {

inline constexpr wchar_t legacyTask[] = L"WinCompositorGuard";
inline constexpr wchar_t taskName[] = L"WinCompositorGuard Protected";
inline constexpr wchar_t executable[] = L"WinCompositorGuard.exe";
inline constexpr wchar_t arguments[] = L"--tray --scheduled";

using File = std::unique_ptr<void, decltype(&CloseHandle)>;
using Local = std::unique_ptr<void, decltype(&LocalFree)>;

inline File open_file(const std::wstring& path, DWORD access, DWORD share, DWORD flags) {
    HANDLE handle = CreateFileW(path.c_str(), access, share, nullptr, OPEN_EXISTING,
                                flags | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    return File(handle == INVALID_HANDLE_VALUE ? nullptr : handle, CloseHandle);
}

inline bool ordinary_object(HANDLE file, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(file) == FILE_TYPE_DISK && GetFileInformationByHandle(file, &info) &&
           !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory &&
           (directory || info.nNumberOfLinks == 1);
}

inline bool trusted_sid(PSID sid) {
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
    // NT SERVICE\TrustedInstaller owns Windows-managed directories on a default installation.
    PSID installer = nullptr;
    if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
                                &installer)) return false;
    Local cleanup(installer, LocalFree);
    return EqualSid(sid, installer) != FALSE;
}

inline bool protected_acl(PSID owner, PACL acl, DWORD forbidden) {
    if (!owner || !trusted_sid(owner) || !acl || !IsValidAcl(acl)) return false;
    GENERIC_MAPPING mapping{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(acl, i, &entry)) return false;
        const auto* header = static_cast<ACE_HEADER*>(entry);
        if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        // Unexpected ACE formats fail closed.
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        DWORD access = ace->Mask;
        MapGenericMask(&access, &mapping);
        if ((access & forbidden) && !trusted_sid(&ace->SidStart)) return false;
    }
    return true;
}

inline constexpr DWORD changeObject = DELETE | WRITE_DAC | WRITE_OWNER | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
inline constexpr DWORD changeDirectory = changeObject | FILE_DELETE_CHILD;
inline constexpr DWORD changeContents = FILE_WRITE_DATA | FILE_APPEND_DATA;
inline constexpr DWORD changeTask = changeDirectory | changeContents | FILE_EXECUTE;

inline bool protected_file(HANDLE file, DWORD forbidden) {
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto error = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &acl, nullptr, &descriptor);
    Local cleanup(descriptor, LocalFree);
    return error == ERROR_SUCCESS && protected_acl(owner, acl, forbidden);
}

inline bool pin_directory_chain(const std::filesystem::path& path, std::vector<File>& handles,
                                bool protectedParents) {
    if (path.root_name().native().size() != 2 || path.root_name().native()[1] != L':' ||
        !path.has_root_directory() || path != path.lexically_normal() ||
        GetDriveTypeW(path.root_path().c_str()) != DRIVE_FIXED) return false;
    auto current = path.root_path();
    const auto pin = [&](bool leaf) {
        auto handle = open_file(current.native(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                                  (protectedParents ? READ_CONTROL : 0),
                                FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_FLAG_BACKUP_SEMANTICS);
        if (!handle || !ordinary_object(handle.get(), true)) return false;
        // Ancestors may allow creating siblings. Their existing children must be
        // protected from deletion, and Program Files must also bar new children.
        if (protectedParents && !protected_file(handle.get(), changeDirectory | (leaf ? changeContents : 0))) {
            return false;
        }
        handles.push_back(std::move(handle));
        return true;
    };

    if (!pin(current == path)) return false;
    for (const auto& part : path.relative_path()) {
        current /= part;
        if (!pin(current == path)) return false;
    }
    return true;
}

struct Source {
    std::vector<File> parents;
    File file{nullptr, CloseHandle};

    explicit Source(const std::wstring& image) {
        if (!pin_directory_chain(std::filesystem::path(image).parent_path(), parents, false)) return;
        file = open_file(image, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_SEQUENTIAL_SCAN);
        if (file && !ordinary_object(file.get(), false)) file.reset();
    }
};

inline std::wstring program_files() {
    wchar_t path[MAX_PATH]{};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES | CSIDL_FLAG_DONT_VERIFY, nullptr,
                               SHGFP_TYPE_CURRENT, path))) return {};
    return path;
}

inline Local security_descriptor(const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr);
    return Local(descriptor, LocalFree);
}

struct Target {
    std::wstring directory;
    std::wstring image;
    std::vector<File> parents;
    File folder{nullptr, CloseHandle};

    explicit Target(const std::wstring& base, bool create) {
        // Task Scheduler expands environment variables in Exec action fields.
        if (base.find(L'%') != std::wstring::npos || !pin_directory_chain(base, parents, true)) return;
        const auto path = base + L"\\WinCompositorGuard";
        if (create) {
            const auto descriptor = security_descriptor(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)");
            if (!descriptor) return;
            SECURITY_ATTRIBUTES security{sizeof(security), descriptor.get(), FALSE};
            if (!CreateDirectoryW(path.c_str(), &security) && GetLastError() != ERROR_ALREADY_EXISTS) return;
        }
        folder = open_file(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           FILE_FLAG_BACKUP_SEMANTICS);
        if (!folder || !ordinary_object(folder.get(), true) ||
            !protected_file(folder.get(), changeDirectory | changeContents)) return;
        directory = path;
        image = directory + L"\\" + executable;
    }

    File open_image(DWORD share = FILE_SHARE_READ) const {
        return open_file(image, GENERIC_READ | READ_CONTROL, share, 0);
    }

    static bool valid_image(HANDLE file) {
        return file && ordinary_object(file, false) && protected_file(file, changeObject | changeContents);
    }
};

inline bool same_file(HANDLE first, HANDLE second) {
    BY_HANDLE_FILE_INFORMATION a{}, b{};
    return GetFileInformationByHandle(first, &a) && GetFileInformationByHandle(second, &b) &&
           a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
}

inline bool copy_bytes(HANDLE source, HANDLE destination) {
    LARGE_INTEGER start{};
    if (!SetFilePointerEx(source, start, nullptr, FILE_BEGIN)) return false;
    BYTE buffer[64 * 1024];
    DWORD read = 0;
    for (;;) {
        if (!ReadFile(source, buffer, sizeof(buffer), &read, nullptr)) return false;
        if (read == 0) return FlushFileBuffers(destination) != FALSE;
        DWORD written = 0;
        if (!WriteFile(destination, buffer, read, &written, nullptr) || written != read) return false;
    }
}

template <class Move, class Wait>
bool publish_staged_image(const std::wstring& staged, Move move, Wait wait) {
    // The daemon can release its lifecycle mutex before Windows unmaps its image.
    constexpr int maxAttempts = 11;
    for (int attempt = 1; attempt <= maxAttempts; ++attempt) {
        const DWORD error = move();
        if (error == ERROR_SUCCESS) return true;
        if (attempt == maxAttempts ||
            (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION &&
             error != ERROR_ACCESS_DENIED && error != ERROR_USER_MAPPED_FILE)) break;
        wait(50);
    }
    DeleteFileW(staged.c_str());
    return false;
}

inline bool stage_image(const Source& source, const Target& target) {
    if (!source.file || target.image.empty()) return false;
    {
        const auto existing = target.open_image(FILE_SHARE_READ | FILE_SHARE_DELETE);
        if (existing) {
            if (!Target::valid_image(existing.get())) return false;
            if (same_file(source.file.get(), existing.get())) return true;
        } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
            return false;
        }
    }

    // Create a new file under the protected directory with our own ACL. A byte
    // copy leaves the source ACL and alternate data streams behind.
    const auto descriptor = security_descriptor(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)");
    GUID id{};
    wchar_t name[40]{};
    if (!descriptor || FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, name, 40)) return false;
    const auto staged = target.directory + L"\\" + name + L".tmp";
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor.get(), FALSE};
    HANDLE handle = CreateFileW(staged.c_str(), GENERIC_WRITE, 0, &security, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    File destination(handle, CloseHandle);
    const bool copied = copy_bytes(source.file.get(), destination.get());
    destination.reset();
    if (!copied) {
        DeleteFileW(staged.c_str());
        return false;
    }
    return publish_staged_image(staged, [&] {
        if (MoveFileExW(staged.c_str(), target.image.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return DWORD{ERROR_SUCCESS};
        return GetLastError();
    }, Sleep);
}

template <class T>
class ComPtr {
public:
    ComPtr() = default;
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ~ComPtr() { if (ptr_) ptr_->Release(); }
    T* operator->() const { return ptr_; }
    T** put() { return &ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }
private:
    T* ptr_ = nullptr;
};

struct Bstr {
    BSTR value;
    explicit Bstr(const wchar_t* text) : value(SysAllocString(text)) {}
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    ~Bstr() { SysFreeString(value); }
};

class ComApartment {
public:
    ComApartment() : result_(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)) {}
    ~ComApartment() { if (SUCCEEDED(result_)) CoUninitialize(); }
    bool ready() const { return SUCCEEDED(result_) || result_ == RPC_E_CHANGED_MODE; }
private:
    HRESULT result_;
};

inline std::wstring current_user_sid() {
    HANDLE handle = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &handle)) return {};
    File token(handle, CloseHandle);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    std::vector<BYTE> buffer(size);
    if (!size || !GetTokenInformation(token.get(), TokenUser, buffer.data(), size, &size)) return {};
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &sid)) return {};
    Local cleanup(sid, LocalFree);
    return sid;
}

inline std::wstring xml_escape(const std::wstring& value) {
    std::wstring out;
    for (wchar_t c : value) {
        if (c == L'&') out += L"&amp;";
        else if (c == L'<') out += L"&lt;";
        else if (c == L'>') out += L"&gt;";
        else out += c;
    }
    return out;
}

inline std::wstring task_definition(const Target& target, const std::wstring& sid) {
    const auto user = xml_escape(sid);
    return L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
           L"<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + user +
           L"</UserId></LogonTrigger></Triggers>"
           L"<Principals><Principal id=\"Author\"><UserId>" + user +
           L"</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>"
           L"</Principal></Principals>"
           L"<Settings><Enabled>false</Enabled><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
           L"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
           L"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
           L"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority>"
           L"<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>"
           L"<Actions Context=\"Author\"><Exec><Command>" + xml_escape(target.image) +
           L"</Command><Arguments>" + arguments + L"</Arguments><WorkingDirectory>" +
           xml_escape(target.directory) + L"</WorkingDirectory></Exec></Actions></Task>";
}

inline bool missing_task(HRESULT hr) {
    // The Scheduler RPC returns PATH_NOT_FOUND for a missing delete target.
    return hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
}

inline std::wstring task_security(const std::wstring& sid) {
    // The account can query the task with its filtered token. Only admins
    // and SYSTEM can change or run it on demand.
    return L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;" + sid + L")";
}

inline bool protected_task_security(const wchar_t* sddl) {
    const auto descriptor = security_descriptor(sddl);
    PSID owner = nullptr;
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    return descriptor && GetSecurityDescriptorOwner(descriptor.get(), &owner, &defaulted) &&
           GetSecurityDescriptorDacl(descriptor.get(), &present, &acl, &defaulted) && present &&
           protected_acl(owner, acl, changeTask);
}

enum class Result { Ready, CopyFailed, RegistrationFailed, RegistrationCleanupFailed };

template <class ReadDescriptor>
bool verify_task_security(ReadDescriptor readDescriptor) {
    BSTR effective = nullptr;
    const HRESULT hr = readDescriptor(&effective);
    const bool valid = hr == S_OK && effective && protected_task_security(effective);
    SysFreeString(effective);
    return valid;
}

template <class Verify, class Enable, class Disable, class Remove>
Result finish_task_registration(Verify verify, Enable enable, Disable disable, Remove remove) {
    if (verify() && enable()) return Result::Ready;
    // An enable error can leave the task's state uncertain. Try both operations
    // so the task is either removed or left disabled if deletion fails.
    disable();
    return remove() ? Result::RegistrationFailed : Result::RegistrationCleanupFailed;
}

class Scheduler {
public:
    Scheduler() {
        if (!apartment_.ready()) return;
        ComPtr<ITaskService> service;
        if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_ITaskService, reinterpret_cast<void**>(service.put())))) return;
        const VARIANT empty{};
        if (FAILED(service->Connect(empty, empty, empty, empty))) return;
        const Bstr root(L"\\");
        if (root.value) service->GetFolder(root.value, folder_.put());
    }

    bool protected_enabled() const {
        ComPtr<IRegisteredTask> task;
        VARIANT_BOOL enabled = VARIANT_FALSE;
        return SUCCEEDED(find(taskName, task)) && task && SUCCEEDED(task->get_Enabled(&enabled)) &&
               enabled == VARIANT_TRUE && has_protected_security(task);
    }

    bool disable(const wchar_t* name) const {
        ComPtr<IRegisteredTask> task;
        const auto hr = find(name, task);
        return missing_task(hr) || (SUCCEEDED(hr) && SUCCEEDED(task->put_Enabled(VARIANT_FALSE)));
    }

    bool remove(const wchar_t* name) const {
        if (!folder_) return false;
        const Bstr path(name);
        if (!path.value) return false;
        const auto hr = folder_->DeleteTask(path.value, 0);
        return SUCCEEDED(hr) || missing_task(hr);
    }

    Result register_task(const Target& target, const std::wstring& sid) const {
        if (!folder_ || sid.empty()) return Result::RegistrationFailed;
        const auto image = target.open_image();
        if (!Target::valid_image(image.get())) return Result::RegistrationFailed;
        const Bstr name(taskName);
        const Bstr xml(task_definition(target, sid).c_str());
        const Bstr sddl(task_security(sid).c_str());
        const Bstr user(sid.c_str());
        if (!name.value || !xml.value || !sddl.value || !user.value) return Result::RegistrationFailed;
        VARIANT account{}, security{}, empty{};
        account.vt = security.vt = VT_BSTR;
        account.bstrVal = user.value;
        security.bstrVal = sddl.value;
        ComPtr<IRegisteredTask> task;
        const auto hr = folder_->RegisterTask(name.value, xml.value,
            TASK_CREATE | TASK_DISABLE | TASK_DONT_ADD_PRINCIPAL_ACE, account, empty,
            TASK_LOGON_INTERACTIVE_TOKEN, security, task.put());
        if (FAILED(hr)) return Result::RegistrationFailed;
        return finish_task_registration(
            [&] { return hr == S_OK && task && has_protected_security(task); },
            [&] { return task->put_Enabled(VARIANT_TRUE) == S_OK; },
            [&] {
                if (!task || task->put_Enabled(VARIANT_FALSE) != S_OK) disable(taskName);
            },
            [&] { return remove(taskName); });
    }

    bool start() const {
        ComPtr<IRegisteredTask> task;
        if (FAILED(find(taskName, task))) return false;
        ComPtr<IRunningTask> running;
        return SUCCEEDED(task->Run(VARIANT{}, running.put()));
    }

private:
    static bool has_protected_security(const ComPtr<IRegisteredTask>& task) {
        return verify_task_security([&](BSTR* descriptor) {
            return task->GetSecurityDescriptor(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, descriptor);
        });
    }

    HRESULT find(const wchar_t* name, ComPtr<IRegisteredTask>& task) const {
        if (!folder_) return E_FAIL;
        const Bstr path(name);
        if (!path.value) return E_OUTOFMEMORY;
        return folder_->GetTask(path.value, task.put());
    }

    ComApartment apartment_;
    ComPtr<ITaskFolder> folder_;
};

template <class Tasks>
bool disable_tasks(Tasks& tasks) {
    const bool legacy = tasks.disable(legacyTask);
    const bool current = tasks.disable(taskName);
    return legacy && current;
}

template <class Tasks>
bool prepare_setup_tasks(Tasks& tasks) {
    // A queued v1.1.0 launch takes the same maintenance mutex and checks
    // only whether the legacy registration exists. Retire that registration
    // before waiting for shutdown, including when setup later has to retry.
    return disable_tasks(tasks) && tasks.remove(legacyTask);
}

template <class Tasks>
bool remove_tasks(Tasks& tasks) {
    const bool legacy = tasks.remove(legacyTask);
    const bool current = tasks.remove(taskName);
    return legacy && current;
}

// Call with the maintenance lock held and both task names disabled. The old
// registration stays retired across staging and registration failures.
template <class Tasks, class Stage, class Publish>
Result replace_task(Tasks& tasks, Stage stage, Publish publish) {
    if (!remove_tasks(tasks)) return Result::RegistrationFailed;
    if (!stage()) return Result::CopyFailed;
    return publish();
}

} // namespace protected_install
