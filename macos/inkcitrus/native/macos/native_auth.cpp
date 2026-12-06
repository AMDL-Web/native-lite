#include "native_auth.h"
#include "crash_probe.h"
#include "../../../../common/cli_v2.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>

extern "C" void* __loader_dlsym(void*, const char*, const void*);
extern "C" void native_call_sret1(void*, void*, void*);

namespace {
struct NativeString { alignas(8) unsigned char bytes[24]{}; };
struct ErrorCode { int value; int padding; void* category; };
struct NativeVector { NativeShared* begin; NativeShared* end; NativeShared* capacity; };

struct State {
    void* library = nullptr;
    void* presentation = nullptr;
    std::string username;
    std::string password;
    std::string sessionDir;
    bool interactive = false;
    AuthOutcome outcome;
    bool active = false;
    std::string dialogKind = "unknown";
} state;

std::mutex diagMutex;

void diagLog(const char* msg) {
    std::lock_guard<std::mutex> lock(diagMutex);
    std::fprintf(stderr, "%s\n", msg);
    std::fflush(stderr);
}

void wipe(std::string& value) {
    native_lite::cli_v2::wipe_string(value);
}

void* symbol(const char* name) {
    auto p = __loader_dlsym(state.library, name, nullptr);
    if (!p) throw std::runtime_error("required native authorization symbol missing");
    return p;
}

template <typename F>
F fn(const char* name) {
    return reinterpret_cast<F>(symbol(name));
}

NativeString stringArgument(const std::string& value) {
    NativeString s;
    if (value.size() <= 22) {
        s.bytes[0] = static_cast<unsigned char>(value.size() << 1);
        std::memcpy(s.bytes + 1, value.data(), value.size());
    } else {
        struct Long { size_t capacity, size; const char* data; };
        size_t capacity = (value.size() + 2) & ~size_t(1);
        Long l{capacity | 1, value.size(), value.c_str()};
        std::memcpy(s.bytes, &l, sizeof(l));
    }
    return s;
}

std::string stringValue(const void* value) {
    if (!value) return {};
    auto p = static_cast<const unsigned char*>(value);
    if (!(p[0] & 1)) {
        size_t n = p[0] >> 1;
        if (n > 22) return {};
        return std::string(reinterpret_cast<const char*>(p + 1), n);
    }
    struct Long { size_t capacity, size; const char* data; };
    Long l;
    std::memcpy(&l, p, sizeof(l));
    if (!l.data || l.size > 4096) return {};
    return std::string(l.data, l.size);
}

std::string classify(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    if (value.find("verification") != std::string::npos || value.find("验证码") != std::string::npos ||
        value.find("验证代码") != std::string::npos) return "verification_rejected";
    if (value.find("expired") != std::string::npos || value.find("过期") != std::string::npos)
        return "session_expired";
    if (value.find("locked") != std::string::npos || value.find("disabled") != std::string::npos ||
        value.find("锁定") != std::string::npos) return "account_locked";
    if (value.find("terms") != std::string::npos || value.find("条款") != std::string::npos)
        return "terms_required";
    if (value.find("connect") != std::string::npos || value.find("network") != std::string::npos ||
        value.find("网络") != std::string::npos) return "network_error";
    if (value.find("account information") != std::string::npos || value.find("password") != std::string::npos ||
        value.find("密码") != std::string::npos) return "account_rejected";
    return "apple_rejected";
}

/* CLI protocol v2: in --authenticate mode 2FA codes arrive via SESSION/2fa.txt
 * after emitting twoFactorRequired on stdout; in --login mode codes are read
 * directly from the current terminal. */
native_lite::cli_v2::TwoFactorReadStatus waitForCode(int challenge, std::string& code) {
    if (state.interactive) {
        return native_lite::cli_v2::wait_for_two_factor_code_interactive(
            std::to_string(challenge),
            code,
            native_lite::cli_v2::kTwoFactorTimeoutSeconds);
    }
    if (state.sessionDir.empty()) return native_lite::cli_v2::TwoFactorReadStatus::kTimedOut;
    return native_lite::cli_v2::wait_for_two_factor_code_file(
               state.sessionDir,
               std::to_string(challenge),
               code,
               native_lite::cli_v2::kTwoFactorTimeoutSeconds,
               native_lite::cli_v2::kTwoFactorPollIntervalMs,
               stdout)
        ? native_lite::cli_v2::TwoFactorReadStatus::kOk
        : native_lite::cli_v2::TwoFactorReadStatus::kTimedOut;
}

void credentials(NativeShared* request, NativeShared*) {
    bool need = fn<uint8_t(*)(void*)>(
        "_ZNK17storeservicescore18CredentialsRequest28requiresHSA2VerificationCodeEv")(request->object) != 0;
    bool cancelled = !state.active;
    std::string supplied = state.password;

    if (need && !cancelled) {
        state.outcome.codeRequested = true;
        int ticket = ++state.outcome.challengeCount;
        if (ticket > 3) {
            cancelled = true;
            state.outcome.cancelled = true;
            state.outcome.reason = "too_many_verification_attempts";
        } else {
            crash_probe_stage("verification_wait");
            std::string code;
            const auto st = waitForCode(ticket, code);
            if (st == native_lite::cli_v2::TwoFactorReadStatus::kOk) {
                supplied += code;
                wipe(code);
                state.outcome.codeSubmitted = true;
                crash_probe_stage("verification_submitted");
                diagLog(state.interactive
                            ? "[INFO] 2FA code received from terminal; submitting"
                            : "[INFO] 2FA code received from file; submitting");
            } else if (st == native_lite::cli_v2::TwoFactorReadStatus::kTimedOut) {
                cancelled = true;
                state.outcome.cancelled = true;
                state.outcome.timedOut = true;
                state.outcome.reason = "two-factor authentication timed out";
                diagLog("[WARN] 2FA code timed out after 180s; cancelling sign-in");
            } else {
                cancelled = true;
                state.outcome.cancelled = true;
                state.outcome.reason = "verification_cancelled";
                diagLog("[WARN] 2FA input cancelled; cancelling sign-in");
            }
        }
    } else if (!need && !cancelled) {
        native_auth_stage("credentials_response");
    }

    // Native presentation responses are retained after the callback returns.
    // Use a heap control block, as Adam does, rather than the legacy stack response.
    auto memory = static_cast<unsigned char*>(std::calloc(1, 80));
    if (!memory) throw std::bad_alloc();
    *reinterpret_cast<void**>(memory) =
        static_cast<unsigned char*>(symbol(
            "_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore19CredentialsResponseENS_9allocatorIS2_EEEE")) +
        16;
    NativeShared response{memory + 24, memory};
    fn<void(*)(void*)>("_ZN17storeservicescore19CredentialsResponseC1Ev")(response.object);
    std::string empty;
    auto username = stringArgument(cancelled ? empty : state.username);
    auto password = stringArgument(cancelled ? empty : supplied);
    fn<void(*)(void*, NativeString*)>(
        "_ZN17storeservicescore19CredentialsResponse11setUserNameERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE")(
        response.object, &username);
    fn<void(*)(void*, NativeString*)>(
        "_ZN17storeservicescore19CredentialsResponse11setPasswordERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEE")(
        response.object, &password);
    fn<void(*)(void*, int)>("_ZN17storeservicescore19CredentialsResponse15setResponseTypeENS0_12ResponseTypeE")(
        response.object, cancelled ? 0 : 2);
    if (!need && !cancelled) native_auth_stage("credentials_submitted");
    fn<void(*)(void*, NativeShared*)>(
        "_ZN20androidstoreservices28AndroidPresentationInterface25handleCredentialsResponseERKNSt6__ndk110shared_ptrIN17storeservicescore19CredentialsResponseEEE")(
        state.presentation, &response);
    wipe(supplied);
}

void dialog(int64_t identifier, NativeShared* request, NativeShared*) {
    auto title = stringValue(fn<void*(*)(void*)>("_ZNK17storeservicescore14ProtocolDialog5titleEv")(request->object));
    auto message = stringValue(fn<void*(*)(void*)>("_ZNK17storeservicescore14ProtocolDialog7messageEv")(request->object));
    bool signIn = title == "Sign In";
    if (!signIn) {
        state.dialogKind = classify(title + " " + message);
        std::lock_guard<std::mutex> lock(diagMutex);
        std::fprintf(stderr, "[INFO] apple dialog kind=%s\n", state.dialogKind.c_str());
        std::fflush(stderr);
    }
    auto memory = static_cast<unsigned char*>(std::calloc(1, 72));
    if (!memory) throw std::bad_alloc();
    *reinterpret_cast<void**>(memory) =
        static_cast<unsigned char*>(symbol(
            "_ZTVNSt6__ndk120__shared_ptr_emplaceIN17storeservicescore22ProtocolDialogResponseENS_9allocatorIS2_EEEE")) +
        16;
    NativeShared response{memory + 24, memory};
    fn<void(*)(void*)>("_ZN17storeservicescore22ProtocolDialogResponseC1Ev")(response.object);
    auto buttons = fn<NativeVector*(*)(void*)>("_ZNK17storeservicescore14ProtocolDialog7buttonsEv")(request->object);
    NativeShared* selected = nullptr;
    if (buttons && buttons->begin && buttons->end >= buttons->begin && buttons->end - buttons->begin <= 32) {
        for (auto b = buttons->begin; b != buttons->end; ++b) {
            auto label = stringValue(fn<void*(*)(void*)>("_ZNK17storeservicescore14ProtocolButton5titleEv")(b->object));
            if ((signIn && label == "Use Existing Apple ID") ||
                (!signIn && (label == "Cancel" || label == "Not Now" || label == "OK"))) {
                selected = b;
                break;
            }
        }
        if (!signIn && !selected && buttons->begin != buttons->end) selected = buttons->begin;
    }
    if (selected) {
        fn<void(*)(void*, NativeShared*)>(
            "_ZN17storeservicescore22ProtocolDialogResponse17setSelectedButtonERKNSt6__ndk110shared_ptrINS_14ProtocolButtonEEE")(
            response.object, selected);
    }
    fn<void(*)(void*, int64_t*, NativeShared*)>(
        "_ZN20androidstoreservices28AndroidPresentationInterface28handleProtocolDialogResponseERKlRKNSt6__ndk110shared_ptrIN17storeservicescore22ProtocolDialogResponseEEE")(
        state.presentation, &identifier, &response);
}

} // namespace

void native_auth_stage(const char* stage) {
    crash_probe_stage(stage);
    std::lock_guard<std::mutex> lock(diagMutex);
    std::fprintf(stderr, "[INFO] auth stage: %s\n", stage ? stage : "");
    std::fflush(stderr);
}

void native_auth_setup(void* library, uintptr_t base, const char* username, const char* password,
                       const char* sessionDir, bool interactive) {
    native_auth_finish();
    state.library = library;
    state.presentation = reinterpret_cast<NativeShared*>(base + 0x22fa0)->object;
    state.username = username ? username : "";
    state.password = password ? password : "";
    state.sessionDir = sessionDir ? sessionDir : "";
    state.interactive = interactive;
    state.outcome = AuthOutcome{};
    state.dialogKind = "unknown";
    state.active = true;
    fn<void(*)(void*, void(*)(NativeShared*, NativeShared*))>(
        "_ZN20androidstoreservices28AndroidPresentationInterface21setCredentialsHandlerEPFvNSt6__ndk110shared_ptrIN17storeservicescore18CredentialsRequestEEENS2_INS_33AndroidCredentialsResponseHandlerEEEE")(
        state.presentation, credentials);
    fn<void(*)(void*, void(*)(int64_t, NativeShared*, NativeShared*))>(
        "_ZN20androidstoreservices28AndroidPresentationInterface16setDialogHandlerEPFvlNSt6__ndk110shared_ptrIN17storeservicescore14ProtocolDialogEEENS2_INS_36AndroidProtocolDialogResponseHandlerEEEE")(
        state.presentation, dialog);
}

AuthOutcome native_auth_run(NativeShared context) {
    native_auth_stage("account_authentication");
    NativeShared flow{};
    native_call_sret1(
        symbol("_ZNSt6__ndk110shared_ptrIN17storeservicescore16AuthenticateFlowEE11make_sharedIJRNS0_INS1_14RequestContextEEEEEES3_DpOT_"),
        &flow, &context);
    if (!flow.object) {
        state.outcome.reason = "flow_creation_failed";
        return state.outcome;
    }
    fn<void(*)(void*)>("_ZN17storeservicescore16AuthenticateFlow3runEv")(flow.object);
    auto response = fn<NativeShared*(*)(void*)>("_ZNK17storeservicescore16AuthenticateFlow8responseEv")(flow.object);
    if (!response || !response->object) {
        if (!state.outcome.timedOut) state.outcome.reason = "no_response";
        return state.outcome;
    }
    state.outcome.responseType =
        fn<int(*)(void*)>("_ZNK17storeservicescore20AuthenticateResponse12responseTypeEv")(response->object);
    state.outcome.accepted = (state.outcome.responseType == 6);
    if (state.outcome.accepted) {
        state.outcome.reason = "accepted";
    } else if (state.outcome.timedOut) {
        state.outcome.reason = "two-factor authentication timed out";
    } else {
        auto customer = __loader_dlsym(state.library, "_ZNK17storeservicescore20AuthenticateResponse15customerMessageEv", nullptr);
        if (customer) {
            auto text = stringValue(reinterpret_cast<void*(*)(void*)>(customer)(response->object));
            if (!text.empty()) state.outcome.reason = classify(text);
            wipe(text);
        }
        auto error = fn<NativeShared*(*)(void*)>("_ZNK17storeservicescore20AuthenticateResponse5errorEv")(response->object);
        if (error && error->object) {
            auto code = fn<ErrorCode*(*)(void*)>("_ZNK17storeservicescore19StoreErrorCondition9errorCodeEv")(error->object);
            if (code) state.outcome.errorCode = code->value;
            auto external = __loader_dlsym(state.library, "_ZNK17storeservicescore19StoreErrorCondition17externalErrorCodeEv", nullptr);
            if (external) {
                auto value = reinterpret_cast<const int64_t*(*)(void*)>(external)(error->object);
                if (value) state.outcome.externalErrorCode = *value;
            }
            const char* text = fn<const char*(*)(void*)>("_ZNK17storeservicescore19StoreErrorCondition4whatEv")(error->object);
            if (text) state.outcome.reason = classify(text);
        }
        if (state.dialogKind != "unknown") state.outcome.reason = state.dialogKind;
        if (state.outcome.cancelled && state.outcome.reason == "unknown") {
            state.outcome.reason = "verification_cancelled";
        }
    }
    return state.outcome;
}

void native_auth_finish() {
    state.active = false;
    wipe(state.username);
    wipe(state.password);
}

#ifdef NATIVE_AUTH_TEST
extern "C" int native_auth_code_test(const char* sessionDir, int challenge, char* output, size_t capacity) {
    state.sessionDir = sessionDir ? sessionDir : "";
    state.interactive = false;
    std::string value;
    bool ok = waitForCode(challenge, value) == native_lite::cli_v2::TwoFactorReadStatus::kOk;
    if (ok && capacity > value.size()) {
        std::memcpy(output, value.c_str(), value.size() + 1);
        wipe(value);
        return 1;
    }
    wipe(value);
    return 0;
}
#endif
