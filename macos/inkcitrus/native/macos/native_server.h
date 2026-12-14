#pragma once
#include <cstdint>
#include <string>
#include "native_auth.h"

// runtimeDir is the directory holding the Android arm64 libraries; the server
// hands it to the template capture so /key can reach libCoreLSKD.
// deviceId is the 16-hex Android device ID configured for this session, exposed
// on /key as `device_id` for wrapper-lite / Rinha compatibility.
int native_server_run(void* library, uintptr_t base, NativeShared context, const std::string& sessionDir,
                      const std::string& runtimeDir, const std::string& deviceId,
                      const std::string& host, int port, bool cors);
