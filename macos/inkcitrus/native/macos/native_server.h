#pragma once
#include <cstdint>
#include <string>
#include "native_auth.h"

// runtimeDir is the directory holding the Android arm64 libraries; the server
// hands it to the template capture so /key can reach libCoreLSKD.
int native_server_run(void* library, uintptr_t base, NativeShared context, const std::string& sessionDir,
                      const std::string& runtimeDir, const std::string& host, int port);
