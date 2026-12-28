cmake_minimum_required(VERSION 3.20)
project(WinCompositorGuard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(WinCompositorGuard WIN32 src/main.cpp src/app.rc)
target_compile_definitions(WinCompositorGuard PRIVATE UNICODE _UNICODE)
set(wcg_windows_libraries
    dwmapi
    dxgi
    gdi32
    psapi
    advapi32
    shell32
    user32
    ole32
    oleaut32
    taskschd
    uuid
    winhttp
)
target_link_libraries(WinCompositorGuard PRIVATE ${wcg_windows_libraries})

if (MINGW)
    target_compile_options(WinCompositorGuard PRIVATE -O2 -Wall -Wextra -municode)
    target_link_options(WinCompositorGuard PRIVATE -municode -static -static-libgcc -static-libstdc++ -s)
elseif (MSVC)
    target_compile_options(WinCompositorGuard PRIVATE /O2 /W4 /EHsc /MT)
    target_link_options(WinCompositorGuard PRIVATE /DEPENDENTLOADFLAG:0x800 /MANIFEST:NO)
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

    add_executable(cpu_topology_test tests/cpu_topology.cpp)
    target_link_libraries(cpu_topology_test PRIVATE ${wcg_windows_libraries})
    add_test(NAME cpu_topology COMMAND cpu_topology_test)
    set_tests_properties(cpu_topology PROPERTIES TIMEOUT 30)

    add_executable(config_parsing_test tests/config_parsing.cpp)
    target_link_libraries(config_parsing_test PRIVATE ${wcg_windows_libraries} ws2_32)
    add_test(NAME config_parsing COMMAND config_parsing_test)
    set_tests_properties(config_parsing PROPERTIES TIMEOUT 30)

    if (MINGW)
        # Link the runtime statically, like the main binary. Otherwise a test loads whichever
        # libstdc++-6.dll comes first on PATH (Git for Windows ships an incompatible one).
        foreach(wcg_test affinity_lifecycle_test session_local_autoheal_test cpu_topology_test config_parsing_test)
            target_link_options(${wcg_test} PRIVATE -static -static-libgcc -static-libstdc++)
        endforeach()
    endif()
endif()
