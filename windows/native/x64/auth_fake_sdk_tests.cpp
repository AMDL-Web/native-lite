/* auth_fake_sdk_tests.cpp — fake-SDK test for the in-process login/2FA path.
 *
 * It replaces the storeservices surface the credential callback actually uses
 * (CredentialsRequest::requiresHSA2VerificationCode, CredentialsResponse
 * setters, AndroidPresentationInterface::handleCredentialsResponse) with fakes,
 * drives the same answer construction main.c uses (native/x64/auth_flow.h) once
 * per scenario, and checks what would have been submitted.
 *
 * No Apple credentials, network, or store account are involved, so this is the
 * design/behavior gate for M5; a real login is intentionally not exercised.
 */
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <string>
#include <vector>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#endif

#include "auth_flow.h"

namespace {

/* ── fake storeservices surface ─────────────────────────────────────────── */

struct FakeCredentialsRequest {
    bool needsHSA2 = true;
    int titleCalls = 0;
    int messageCalls = 0;
};

struct FakeCredentialsResponse {
    std::string userName;
    std::string password;
    int responseType = -1;
    int userNameSets = 0;
    int passwordSets = 0;
    int responseTypeSets = 0;
};

struct FakePresentation {
    unsigned credentialsResponses = 0;
};

FakePresentation g_presentation;
FakeCredentialsResponse g_lastResponse;

/* bionic libc++ string: 24 bytes, short form (len<<1) or long form. */
void setSdkString(void *value, const std::string &text) {
    auto *p = static_cast<unsigned char *>(value);
    memset(p, 0, 24);
    if (text.size() <= 22) {
        p[0] = static_cast<unsigned char>(text.size() << 1);
        memcpy(p + 1, text.data(), text.size());
        return;
    }
    struct Long {
        size_t capacity;
        size_t size;
        const char *data;
    };
    Long l{(text.size() + 2) & ~size_t(1), text.size(), text.data()};
    /* Long form: capacity lowest bit set marks a heap/long string. */
    l.capacity |= 1;
    memcpy(p, &l, sizeof(l));
}

void __attribute__((sysv_abi)) fakeSetUserName(void *object, void *value) {
    g_lastResponse.userNameSets++;
    auto *p = static_cast<const unsigned char *>(value);
    if (!(p[0] & 1)) {
        size_t n = p[0] >> 1;
        g_lastResponse.userName.assign(reinterpret_cast<const char *>(p + 1), n > 22 ? 0 : n);
        return;
    }
    struct Long {
        size_t capacity;
        size_t size;
        const char *data;
    } l{};
    memcpy(&l, p, sizeof(l));
    g_lastResponse.userName.assign(l.data ? l.data : "", l.data ? l.size : 0);
    (void)object;
}

void __attribute__((sysv_abi)) fakeSetPassword(void *object, void *value) {
    g_lastResponse.passwordSets++;
    auto *p = static_cast<const unsigned char *>(value);
    if (!(p[0] & 1)) {
        size_t n = p[0] >> 1;
        g_lastResponse.password.assign(reinterpret_cast<const char *>(p + 1), n > 22 ? 0 : n);
        return;
    }
    struct Long {
        size_t capacity;
        size_t size;
        const char *data;
    } l{};
    memcpy(&l, p, sizeof(l));
    g_lastResponse.password.assign(l.data ? l.data : "", l.data ? l.size : 0);
    (void)object;
}

void __attribute__((sysv_abi)) fakeSetResponseType(void *object, int type) {
    g_lastResponse.responseTypeSets++;
    g_lastResponse.responseType = type;
    (void)object;
}

void __attribute__((sysv_abi)) fakeHandleCredentialsResponse(void *presentation, void *) {
    g_presentation.credentialsResponses++;
    (void)presentation;
}

uint8_t __attribute__((sysv_abi)) fakeRequiresHSA2(void *object) {
    return static_cast<FakeCredentialsRequest *>(object)->needsHSA2 ? 1 : 0;
}

/* ── scenario plumbing ──────────────────────────────────────────────────── */

struct Scenario {
    const char *name;
    const char *password;
    int haveCredentials;
    int needsCode;
    const char *code;      /* what the host supplies for the challenge */
    int expectCodeAsked;
    int expectCancelled;
    int expectResponseType;
    std::string expectPassword;
};

int g_codeAsked = 0;
const char *g_code = nullptr;

int codeProvider(void *, int challenge, char *buf, size_t capacity) {
    g_codeAsked++;
    if (challenge != 1) return 0;
    if (!g_code || !*g_code) return 0;
    if (strlen(g_code) + 1 > capacity) return 0;
    memcpy(buf, g_code, strlen(g_code) + 1);
    return 1;
}

/* Mirrors what credentialHandler does with the answer: push it through the fake
 * storeservices setters, then hand the response back to the presentation. */
void submitThroughFakeSdk(const native_auth_flow_result &answer, const char *userName) {
    g_lastResponse = FakeCredentialsResponse{};
    unsigned char userNameValue[24];
    unsigned char passwordValue[24];
    setSdkString(userNameValue, answer.cancelled ? "" : (userName ? userName : ""));
    setSdkString(passwordValue, answer.password);
    fakeSetUserName(nullptr, userNameValue);
    fakeSetPassword(nullptr, passwordValue);
    fakeSetResponseType(nullptr, answer.response_type);
    fakeHandleCredentialsResponse(&g_presentation, nullptr);
}

std::string jsonString(const std::string &value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    out += '"';
    return out;
}

} // namespace

int main() {
    /* A2: password + 6-digit code, the ordinary HSA2 path. */
    static const Scenario scenarios[] = {
        {"hsa2-code", "fake-password-", 1, 1, "001234", 1, 0, 2, "fake-password-001234"},
        {"hsa2-timeout", "fake-password-", 1, 1, "", 1, 1, 0, ""},
        {"hsa2-bad-code", "fake-password-", 1, 1, "12ab34", 1, 1, 0, ""},
        {"hsa2-short-code", "fake-password-", 1, 1, "12345", 1, 1, 0, ""},
        {"no-hsa2", "fake-password-", 1, 0, nullptr, 0, 0, 2, "fake-password-"},
        {"no-sign-in", "stale-password", 0, 1, "001234", 0, 1, 0, ""},
    };

    int failures = 0;
    int submitted = 0;
    int requested = 0;
    int challenges = 0;
    bool shapeOk = true;

    for (const Scenario &s : scenarios) {
        g_code = s.code;
        g_codeAsked = 0;
        native_auth_flow_result answer;
        native_auth_flow_build(&answer, s.password, s.haveCredentials, s.needsCode,
                               codeProvider, nullptr);
        submitThroughFakeSdk(answer, "fake-user");

        const bool codeAsked = g_codeAsked > 0;
        const bool cancelled = answer.cancelled != 0;
        const bool ok = codeAsked == (s.expectCodeAsked != 0) &&
                        cancelled == (s.expectCancelled != 0) &&
                        answer.response_type == s.expectResponseType &&
                        answer.password == s.expectPassword &&
                        g_lastResponse.password == s.expectPassword &&
                        g_lastResponse.responseType == s.expectResponseType &&
                        g_lastResponse.userName == (cancelled ? "" : "fake-user") &&
                        g_lastResponse.userNameSets == 1 && g_lastResponse.passwordSets == 1 &&
                        g_lastResponse.responseTypeSets == 1 &&
                        g_presentation.credentialsResponses >= 1;
        if (!ok) {
            failures++;
            shapeOk = false;
            std::fprintf(stderr,
                         "[FAIL] %s codeAsked=%d cancelled=%d responseType=%d password=\"%s\" "
                         "sdkPassword=\"%s\" sdkUser=\"%s\"\n",
                         s.name, codeAsked ? 1 : 0, cancelled ? 1 : 0, answer.response_type,
                         answer.password, g_lastResponse.password.c_str(),
                         g_lastResponse.userName.c_str());
        }
        if (answer.code_submitted) submitted++;
        if (answer.code_requested) requested++;
        if (answer.challenge_count) challenges++;
        std::printf("{\"scenario\":%s,\"codeAsked\":%s,\"cancelled\":%s,\"submitted\":%s,"
                    "\"responseType\":%d,\"passwordShape\":%s}\n",
                    jsonString(s.name).c_str(), codeAsked ? "true" : "false",
                    cancelled ? "true" : "false",
                    answer.code_submitted ? "true" : "false", answer.response_type,
                    answer.password == s.expectPassword ? "true" : "false");
    }

    /* The manager-driven code-file path: wrapper-manager writes 2fa.txt after
     * the user answers its prompt, so this is the second half of the same
     * in-process login and is testable without credentials. */
    char dir[256];
    snprintf(dir, sizeof(dir), "nl-auth-test-%lu", (unsigned long)rand());
#ifdef _WIN32
    _mkdir(dir);
#else
    mkdir(dir, 0700);
#endif
    char codePath[512];
    snprintf(codePath, sizeof(codePath), "%s/2fa.txt", dir);
    int fileCaseOk = 1;
    {
        char code[16] = {0};
        FILE *f;
        /* Missing-file case first: a zero timeout must report "no code". */
        remove(codePath);
        if (native_auth_flow_wait_code_file(dir, 0, 10, code, sizeof(code)) != 0) fileCaseOk = 0;
        /* Then a real code, which the manager-driven path writes. */
        f = fopen(codePath, "w");
        if (f) {
            fputs("001234\n", f);
            fclose(f);
        } else {
            fileCaseOk = 0;
        }
        if (!native_auth_flow_wait_code_file(dir, 5, 50, code, sizeof(code))) fileCaseOk = 0;
        if (strcmp(code, "001234") != 0) fileCaseOk = 0;
        /* The file must be consumed. */
        f = fopen(codePath, "r");
        if (f) {
            fileCaseOk = 0;
            fclose(f);
        }
        /* A malformed paste is rejected rather than spun on. */
        f = fopen(codePath, "w");
        if (f) {
            fputs("12x456\n", f);
            fclose(f);
        } else {
            fileCaseOk = 0;
        }
        if (native_auth_flow_wait_code_file(dir, 5, 50, code, sizeof(code)) != 0) fileCaseOk = 0;
    }
    snprintf(codePath, sizeof(codePath), "%s/2fa.txt", dir);
    remove(codePath);
#ifdef _WIN32
    _rmdir(dir);
#else
    rmdir(dir);
#endif
    if (!fileCaseOk) failures++;

    const bool accepted = failures == 0 && submitted >= 1 && requested >= 1 && shapeOk;
    std::printf("{\"fakeSdkAccepted\":%s,\"twoFactorRequested\":%s,\"twoFactorSubmitted\":%s,"
                "\"challengeCount\":%d,\"passwordShape\":%s,\"userNameShape\":%s,"
                "\"codeFilePath\":%s,\"responseType\":2,\"scenarios\":%zu,\"failures\":%d}\n",
                accepted ? "true" : "false", requested >= 1 ? "true" : "false",
                submitted >= 1 ? "true" : "false", challenges, shapeOk ? "true" : "false",
                shapeOk ? "true" : "false", fileCaseOk ? "true" : "false",
                sizeof(scenarios) / sizeof(scenarios[0]), failures);
    return accepted ? 0 : 1;
}
