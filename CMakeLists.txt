cmake_minimum_required(VERSION 3.20)
project(WinCompositorGuard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(WinCompositorGuard WIN32 src/main.cpp src/app.rc)
target_compile_definitions(WinCompositorGuard PRIVATE UNICODE _UNICODE)
set(wcg_windows_libraries
    bcrypt
    dwmapi
    dxgi
    gdi32
    psapi
    advapi32
    shell32
    user32
    ole32
    winhttp
    oleaut32
    taskschd
    uuid
)
target_link_libraries(WinCompositorGuard PRIVATE ${wcg_windows_libraries})

if (MINGW)
    target_compile_options(WinCompositorGuard PRIVATE -O2 -Wall -Wextra -municode)
    target_link_options(WinCompositorGuard PRIVATE -municode -static -static-libgcc -static-libstdc++ -s)
elseif (MSVC)
    target_compile_options(WinCompositorGuard PRIVATE /O2 /W4 /EHsc /MT)
    target_link_options(WinCompositorGuard PRIVATE /DEPENDENTLOADFLAG:0x800)
endif()

include(CTest)
if (BUILD_TESTING)
    add_executable(affinity_lifecycle_test tests/affinity_lifecycle.cpp)
    target_link_libraries(affinity_lifecycle_test PRIVATE ${wcg_windows_libraries})
    add_test(NAME affinity_lifecycle COMMAND affinity_lifecycle_test)
    set_tests_properties(affinity_lifecycle PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

    add_executable(session_local_autoheal_test tests/session_local_autoheal.cpp)
    target_link_libraries(session_local_autoheal_test PRIVATE ${wcg_windows_libraries})
    add_test(NAME session_local_autoheal COMMAND session_local_autoheal_test)
    set_tests_properties(session_local_autoheal PROPERTIES TIMEOUT 30)

    add_executable(protected_install_test tests/protected_install.cpp)
    target_compile_definitions(protected_install_test PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(protected_install_test PRIVATE ${wcg_windows_libraries})
    add_test(NAME protected_install COMMAND protected_install_test)
    set_tests_properties(protected_install PROPERTIES TIMEOUT 30)

    add_executable(profile_access_test tests/profile_access.cpp)
    target_link_libraries(profile_access_test PRIVATE ${wcg_windows_libraries})
    add_test(NAME profile_access COMMAND profile_access_test)
    set_tests_properties(profile_access PROPERTIES TIMEOUT 30)

    find_program(WCG_PWSH pwsh)
    if (WCG_PWSH)
        add_test(NAME install_script COMMAND "${WCG_PWSH}" -NoProfile -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/install_script.ps1")
        set_tests_properties(install_script PROPERTIES TIMEOUT 30)
    endif()
endif()
