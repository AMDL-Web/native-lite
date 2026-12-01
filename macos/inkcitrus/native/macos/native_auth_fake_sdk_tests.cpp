#include "native_auth.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <unordered_map>

/* Fake-SDK test for the in-process login/2FA path.  It implements just the
 * storeservices surface native_auth.cpp uses, drives one HSA2 challenge, and
 * verifies that the submitted response is username + password + 6-digit code.
 * No real Apple credentials or network are involved. */

namespace {

struct FakePresentation {
    void (*credentialsHandler)(NativeShared*, NativeShared*) = nullptr;
    void (*dialogHandler)(int64_t, NativeShared*, NativeShared*) = nullptr;
};

struct FakeCredentialsRequest { bool needsHSA2 = true; };
struct FakeAuthenticateResponse { int type = 6; };
struct FakeAuthenticateFlow { FakeAuthenticateResponse response; };
struct FakeCredentialsResponse {
    std::string userName;
    std::string password;
    int responseType = -1;
};

FakePresentation fakePresentation;
FakeCredentialsRequest fakeCredentialsRequest;
FakeAuthenticateFlow fakeFlow;
NativeShared fakeFlowShared{&fakeFlow, nullptr};
NativeShared fakeAuthResponseShared{&fakeFlow.response, nullptr};
FakeCredentialsResponse* lastCredentialsResponse = nullptr;
unsigned char fakeVtableStorage[64]{};

std::string sdkString(const void* value) {
    if (!value) return {};
    const auto* p = static_cast<const unsigned char*>(value);
    if (!(p[0] & 1)) {
        size_t n = p[0] >> 1;
        if (n > 22) return {};
        return std::string(reinterpret_cast<const char*>(p + 1), n);
    }
    struct Long { size_t capacity, size; const char* data; };
    Long l{};
    memcpy(&l, p, sizeof(l));
    if (!l.data || l.size > 4096) return {};
    return std::string(l.data, l.size);
}

void fakeSetCredentialsHandler(void* presentation, void (*handler)(NativeShared*, NativeShared*)) {
    static_cast<FakePresentation*>(presentation)->credentialsHandler = handler;
}

void fakeSetDialogHandler(void* presentation, void (*handler)(int64_t, NativeShared*, NativeShared*)) {
    static_cast<FakePresentation*>(presentation)->dialogHandler = handler;
}

/* shared_ptr's C++ object return uses the indirect-result register.  A
 * non-trivial destructor keeps this host fake on the same AAPCS path. */
struct FakeSharedReturn {
    void* object = nullptr;
    void* control = nullptr;
    ~FakeSharedReturn() {}
};

FakeSharedReturn fakeMakeAuthenticateFlow(NativeShared*) {
    FakeSharedReturn out;
    out.object = fakeFlowShared.object;
    out.control = fakeFlowShared.control;
    return out;
}

void fakeAuthenticateFlowRun(void*) {
    if (fakePresentation.credentialsHandler) {
        NativeShared request{&fakeCredentialsRequest, nullptr};
        NativeShared responseHandler{nullptr, nullptr};
        fakePresentation.credentialsHandler(&request, &responseHandler);
    }
}

NativeShared* fakeAuthenticateFlowResponse(void*) {
    return &fakeAuthResponseShared;
}

int fakeAuthenticateResponseType(void* object) {
    return static_cast<FakeAuthenticateResponse*>(object)->type;
}

uint8_t fakeRequiresHSA2(void* object) {
    return static_cast<FakeCredentialsRequest*>(object)->needsHSA2 ? 1 : 0;
}

void fakeCredentialsResponseCtor(void* object) {
    auto* response = new (object) FakeCredentialsResponse();
    lastCredentialsResponse = response;
}

void fakeSetUserName(void* object, void* value) {
    static_cast<FakeCredentialsResponse*>(object)->userName = sdkString(value);
}

void fakeSetPassword(void* object, void* value) {
    static_cast<FakeCredentialsResponse*>(object)->password = sdkString(value);
}

void fakeSetResponseType(void* object, int type) {
    static_cast<FakeCredentialsResponse*>(object)->responseType = type;
}

void fakeHandleCredentialsResponse(void*, NativeShared*) {
    /* The response was already recorded by the fake setters. */
}

void fakeHandleProtocolDialogResponse(void*, int64_t*, NativeShared*) {}

using SymbolMap = std::unordered_map<std::string, void*>;
SymbolMap makeSymbols() {
    return {
        {"_ZN20androidstoreservices28AndroidPresentationInterface21setCredentialsHandlerEPFvNSt6__ndk110shared_ptrIN17storeservicescore18CredentialsRequestEEENS2_INS_33AndroidCredentialsResponseHandlerEEEE", reinterpret_cast<void*>(&fakeSetCredentialsHandler)},
        {"_ZN20androidstoreservices28AndroidPresentationInterface16setDialogHandlerEPFvlNSt6__ndk110shared_ptrIN17storeservicescore14ProtocolDialogEEENS2_INS_36AndroidProtocolDialogResponseHandlerEEEE", reinterpret_cast<void*>(&fakeSetDialogHandler)},
        {"_ZNSt6__ndk110shared_ptrIN17storeservicescore16AuthenticateFlowEE11make_sharedIJRNS0_INS1_14RequestContextEEEEEES3_DpOT_", reinterpret_cast<void*>(&fakeMakeAuthenticateFlow)},
        {"_ZN17storeservicescore16AuthenticateFlow3runEv", reinterpret_cast<void*>(&fakeAuthenticateFlowRun)},
        {"_ZNK17storeservicescore16AuthenticateFlow8responseEv", reinterpret_cast<void*>(&fakeAuthenticateFlowResponse)},
        {"_ZNK17storeservicescore20AuthenticateResponse12responseTypeEv", reinterpret_cast<void*>(&fakeAuthenticateResponseType)},
        {"_ZNK17storeservicescore18CredentialsRequest28requiresHSA2VerificationCodeEv", reinterpret_cast<void*>(&fakeRequiresHSA2)},
        {"_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore19CredentialsResponseENS_9allocatorIS2_EEEE", fakeVtableStorage},
        {"_ZN17storeservicescore19CredentialsResponseC1Ev", reinterpret_cast<void*>(&fakeCredentialsResponseCtor)},
        {"_ZN17storeservicescore19CredentialsResponse11setUserNameERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE", reinterpret_cast<void*>(&fakeSetUserName)},
        {"_ZN17storeservicescore19CredentialsResponse11setPasswordERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE", reinterpret_cast<void*>(&fakeSetPassword)},
        {"_ZN17storeservicescore19CredentialsResponse15setResponseTypeENS0_12ResponseTypeE", reinterpret_cast<void*>(&fakeSetResponseType)},
        {"_ZN20androidstoreservices28AndroidPresentationInterface25handleCredentialsResponseERKNSt6__ndk110shared_ptrIN17storeservicescore19CredentialsResponseEEE", reinterpret_cast<void*>(&fakeHandleCredentialsResponse)},
        {"_ZN20androidstoreservices28AndroidPresentationInterface28handleProtocolDialogResponseERKlRKNSt6__ndk110shared_ptrIN17storeservicescore22ProtocolDialogResponseEEE", reinterpret_cast<void*>(&fakeHandleProtocolDialogResponse)},
    };
}

SymbolMap& symbols() {
    static SymbolMap map = makeSymbols();
    return map;
}

} // namespace

extern "C" void* __loader_dlsym(void*, const char* name, const void*) {
    auto it = symbols().find(name ? name : "");
    return it == symbols().end() ? nullptr : it->second;
}

void crash_probe_stage(const char*) {}

int main() {
    constexpr uintptr_t presentationOffset = 0x22fa0;
    auto* presentationSlot = static_cast<unsigned char*>(calloc(1, sizeof(NativeShared)));
    if (!presentationSlot) return 2;
    auto* shared = reinterpret_cast<NativeShared*>(presentationSlot);
    shared->object = &fakePresentation;
    shared->control = nullptr;
    uintptr_t fakeBase = reinterpret_cast<uintptr_t>(presentationSlot) - presentationOffset;

    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path sessionDir =
        std::filesystem::temp_directory_path() / ("native-auth-fake-sdk-" + std::to_string(stamp));
    std::error_code ec;
    std::filesystem::create_directories(sessionDir, ec);
    const std::filesystem::path codePath = sessionDir / "2fa.txt";
    // Pre-seed a stale file to verify wait_for_two_factor_code_file clears it before waiting.
    {
        std::ofstream stale(codePath, std::ios::binary);
        stale << "999999\n";
    }
    std::thread writer([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        const std::filesystem::path tmp = sessionDir / "2fa.txt.tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            out << "001234\n";
        }
        std::error_code renEc;
        std::filesystem::rename(tmp, codePath, renEc);
    });

    native_auth_setup(nullptr, fakeBase, "fake-user", "fake-password-", sessionDir.c_str());
    NativeShared context{nullptr, nullptr};
    AuthOutcome outcome = native_auth_run(context);
    native_auth_finish();
    writer.join();

    const bool codeFileDeleted = !std::filesystem::exists(codePath);
    std::filesystem::remove_all(sessionDir, ec);

    bool passwordShape = false;
    bool userShape = false;
    int responseType = -1;
    if (lastCredentialsResponse) {
        const std::string suffix = "001234";
        passwordShape = lastCredentialsResponse->password.size() == std::strlen("fake-password-") + suffix.size() &&
                        lastCredentialsResponse->password.compare(lastCredentialsResponse->password.size() - suffix.size(), suffix.size(), suffix) == 0;
        userShape = lastCredentialsResponse->userName == "fake-user";
        responseType = lastCredentialsResponse->responseType;
        lastCredentialsResponse->~FakeCredentialsResponse();
        lastCredentialsResponse = nullptr;
    }
    free(presentationSlot);

    bool ok = outcome.accepted && outcome.codeRequested && outcome.codeSubmitted &&
              !outcome.cancelled && !outcome.timedOut && outcome.challengeCount == 1 &&
              passwordShape && userShape && responseType == 2 && codeFileDeleted;
    std::printf("{\"fakeSdkAccepted\":%s,\"twoFactorRequested\":%s,\"twoFactorSubmitted\":%s,\"challengeCount\":%d,\"passwordShape\":%s,\"userNameShape\":%s,\"responseType\":%d,\"codeFileDeleted\":%s}\n",
                outcome.accepted ? "true" : "false",
                outcome.codeRequested ? "true" : "false",
                outcome.codeSubmitted ? "true" : "false",
                outcome.challengeCount,
                passwordShape ? "true" : "false",
                userShape ? "true" : "false",
                responseType,
                codeFileDeleted ? "true" : "false");
    return ok ? 0 : 1;
}
