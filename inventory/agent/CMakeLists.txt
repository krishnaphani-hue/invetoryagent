cmake_minimum_required(VERSION 3.16)
project(InventoryAgent CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
enable_testing()

# Portable core + one platform layer. Windows is the shipping build (build.bat does the same with cl directly);
# the Linux and macOS layers are added in platform/linux and platform/macos.
set(CORE core/agent.cpp)

if(WIN32)
  # PostgreSQL mode needs libpq: -DPG_ROOT="C:/Program Files/PostgreSQL/16". Without it the agent is HTTP-only.
  add_executable(InventoryAgent WIN32 ${CORE} platform/win/platform_win.cpp platform/win/service_win.cpp
                 InventoryAgent.manifest)
  target_compile_definitions(InventoryAgent PRIVATE UNICODE _UNICODE)
  target_link_libraries(InventoryAgent PRIVATE advapi32 iphlpapi ws2_32 version winhttp user32 shell32)
  set_target_properties(InventoryAgent PROPERTIES LINK_FLAGS "/ENTRY:wmainCRTStartup")
  if(MSVC)
    target_compile_options(InventoryAgent PRIVATE /utf-8 /W3 /EHsc)
    set_property(TARGET InventoryAgent PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
  endif()
  if(PG_ROOT)
    target_compile_definitions(InventoryAgent PRIVATE INVENTORY_POSTGRES)
    target_include_directories(InventoryAgent PRIVATE "${PG_ROOT}/include")
    target_link_libraries(InventoryAgent PRIVATE "${PG_ROOT}/lib/libpq.lib")
  endif()
endif()

if(UNIX AND NOT APPLE)
  add_executable(InventoryAgent ${CORE} platform/linux/platform_linux.cpp platform/linux/linux_parse.cpp
                 platform/linux/main_linux.cpp)
  target_compile_options(InventoryAgent PRIVATE -Wall -Wextra)
  target_link_options(InventoryAgent PRIVATE -static-libstdc++ -static-libgcc)
endif()

add_executable(linux_parse_test tests/linux_parse_test.cpp platform/linux/linux_parse.cpp)
add_test(NAME linux_parse_test COMMAND linux_parse_test)

# Tests for the portable core (in-memory fake platform; runs anywhere)
add_executable(core_test tests/core_test.cpp ${CORE})
add_test(NAME core_test COMMAND core_test)
