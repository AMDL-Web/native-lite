#pragma once
// Process-level counters for the periodic [stats] line.
//
// Kept deliberately tiny and dependency-free: a long soak only needs resident
// memory and OS thread count, both of which exist on every supported host.

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/task_info.h>
#elif defined(__linux__)
#include <cstdio>
#include <unistd.h>
#endif

namespace native_lite {

inline unsigned long process_rss_kb() {
#if defined(__APPLE__)
    mach_task_basic_info info{};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS) {
        return 0;
    }
    return static_cast<unsigned long>(info.resident_size / 1024);
#elif defined(__linux__)
    long pages = 0;
    FILE* file = std::fopen("/proc/self/statm", "r");
    if (!file) return 0;
    if (std::fscanf(file, "%*d %ld", &pages) != 1) pages = 0;
    std::fclose(file);
    return pages > 0 ? static_cast<unsigned long>(pages) * (sysconf(_SC_PAGESIZE) / 1024) : 0;
#else
    return 0;
#endif
}

inline unsigned process_thread_count() {
#if defined(__APPLE__)
    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return 0;
    for (mach_msg_type_number_t i = 0; i < count; ++i) {
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads),
                  count * sizeof(thread_act_t));
    return count;
#elif defined(__linux__)
    FILE* file = std::fopen("/proc/self/status", "r");
    if (!file) return 0;
    unsigned count = 0;
    char line[256];
    while (std::fgets(line, sizeof(line), file)) {
        if (std::sscanf(line, "Threads: %u", &count) == 1) break;
    }
    std::fclose(file);
    return count;
#else
    return 0;
#endif
}

} // namespace native_lite
