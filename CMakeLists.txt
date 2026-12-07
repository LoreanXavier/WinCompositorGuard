cmake_minimum_required(VERSION 3.20)
project(WinCompositorGuard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(WinCompositorGuard WIN32 src/main.cpp src/app.rc)
target_compile_definitions(WinCompositorGuard PRIVATE UNICODE _UNICODE)
target_link_libraries(WinCompositorGuard PRIVATE
    dwmapi
    dxgi
    gdi32
    psapi
    advapi32
    shell32
    user32
    ole32
    winhttp
    bcrypt
)

if (MINGW)
    target_compile_options(WinCompositorGuard PRIVATE -O2 -Wall -Wextra -municode)
    target_link_options(WinCompositorGuard PRIVATE -municode -static -static-libgcc -static-libstdc++ -s)
elseif (MSVC)
    target_compile_options(WinCompositorGuard PRIVATE /O2 /W4 /EHsc /MT)
endif()
