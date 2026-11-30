#pragma once
#include <sys/ucontext.h>
#include <cstdint>
#include <cstddef>

bool arm64_capture_install(uintptr_t address);
bool arm64_capture_handle(ucontext_t* context);
bool arm64_capture_done();
size_t arm64_capture_write(const char* path);
