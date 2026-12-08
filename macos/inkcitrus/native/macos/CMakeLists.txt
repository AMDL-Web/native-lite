cmake_minimum_required(VERSION 3.20)
project(MyGoNativeCoreProbe LANGUAGES C CXX ASM)
set(CMAKE_CXX_STANDARD 17)
set(IS_64BIT TRUE)
add_subdirectory(../mc-logger logger)
add_subdirectory(../mc-elf-header elf-header)
add_subdirectory(../mc-epoll-shim epoll)
add_subdirectory(../android-libc-shim libc-shim)
add_subdirectory(../android-linker android-linker)
add_executable(core-loader core_loader.cpp native_auth.cpp native_auth.S aapcs_printf.cpp aapcs_printf.S platform_symbols.cpp file_lock_compat.cpp crash_probe.cpp android_syscall_bridge.cpp arm64_capture.cpp native_tokens.cpp native_server.cpp native_apple_api.cpp key_context.cpp guest_threads.cpp ${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/cJSON.c template_capture.cpp)
target_include_directories(core-loader PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party)
target_link_libraries(core-loader PRIVATE linker libc-shim)
add_executable(native-auth-fake-sdk-tests native_auth_fake_sdk_tests.cpp native_auth.cpp native_auth.S)
add_executable(file-lock-tests file_lock_tests.cpp file_lock_compat.cpp)
target_link_libraries(file-lock-tests PRIVATE libc-shim)

# Shared key-lane cache policy regression test (common/key_lane_cache.hpp):
# proves the prefetch lane is never cached and stale generations are dropped.
add_executable(key-lane-cache-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/key_lane_cache_tests.cpp)

# Shared periodic token refresh scheduler unit test (common/token_refresh_scheduler.hpp).
add_executable(token-refresh-scheduler-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/token_refresh_scheduler_tests.cpp)

# Shared CLI protocol v2 unit test (common/cli_v2.hpp).
add_executable(cli-v2-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/cli_v2_tests.cpp)

# Shared FairPlay AES-128-CBC extractor unit test (common/fairplay_aes_extract.hpp).
add_executable(fairplay-aes-extract-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/fairplay_aes_extract_tests.cpp)

# Shared TLS policy & purchase-vector guard unit test.
add_executable(tls-and-vector-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/tls_and_vector_tests.cpp)

# Shared wrapper-lite / Rinha protocol compatibility & ELF GOT locator unit test.
add_executable(wrapper-compat-tests
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/wrapper_compat_tests.cpp)

# Deterministic guest thread cap test (refusal path cannot be reached by the
# light soak workload).
add_executable(guest-threads-tests guest_threads_tests.cpp guest_threads.cpp)
target_link_libraries(guest-threads-tests PRIVATE libc-shim)

# Deterministic SIGABRT recovery barrier test (crash_probe_call_guarded).
add_executable(crash-probe-guard-tests crash_probe_guard_tests.cpp crash_probe.cpp android_syscall_bridge.cpp arm64_capture.cpp)
target_link_libraries(crash-probe-guard-tests PRIVATE linker)
