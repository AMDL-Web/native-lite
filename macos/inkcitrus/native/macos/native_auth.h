#pragma once
#include <cstdint>
#include <string>

struct NativeShared { void* object; void* control; };

struct AuthOutcome {
    bool accepted = false;
    bool codeRequested = false;
    bool codeSubmitted = false;
    bool cancelled = false;
    bool timedOut = false;
    int responseType = -1;
    int errorCode = 0;
    int challengeCount = 0;
    int64_t externalErrorCode = 0;
    std::string reason = "unknown";
};

void native_auth_setup(void* library, uintptr_t base, const char* username, const char* password,
                       const char* sessionDir, bool interactive = false);
AuthOutcome native_auth_run(NativeShared context);
void native_auth_finish();
void native_auth_stage(const char* stage);
