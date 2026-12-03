cmake_minimum_required(VERSION 3.20)
project(HWIDSpoofer CXX)

set(CMAKE_CXX_STANDARD 17)

# Usermode CLI
add_executable(hwid-spoofer-cli
    usermode/main.cpp
    usermode/spoof_volume.cpp
)
target_compile_definitions(hwid-spoofer-cli PRIVATE UNICODE _UNICODE)
target_link_libraries(hwid-spoofer-cli PRIVATE ntdll)
target_compile_options(hwid-spoofer-cli PRIVATE /W4 /WX /EHsc)

# Kernel driver must be built with WDK — see build.bat
# CMake here is for the usermode companion only
message(STATUS "Kernel driver (.sys) requires WDK build — run build.bat")
