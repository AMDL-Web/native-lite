#pragma once
#include <cstdint>
#include <string>
#include "native_auth.h"

int native_server_run(void* library, uintptr_t base, NativeShared context, const std::string& sessionDir, int port);
