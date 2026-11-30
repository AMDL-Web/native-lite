/* auth_flow.h — credential/HSA2 answer construction for the in-process login.
 *
 * The storeservices credential callback is the one place a native login can go
 * wrong without touching Apple's servers: asking for a code that is never
 * submitted, submitting the bare password after a verification challenge
 * (Apple counts that as a wrong attempt and repeated ones lock the account), or
 * answering a sign-in that nobody started.  The decision is small and is worth
 * testing without credentials, so it lives here — shared by the production
 * callback in main.c and by native/auth_fake_sdk_tests.cpp, which drives it
 * against a fake storeservices surface.
 *
 * C99 header-only: main.c is C, the test is C++.
 */
#ifndef NATIVE_AUTH_FLOW_H
#define NATIVE_AUTH_FLOW_H

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
/* main.c includes winsock2.h first, so windows.h here is the supported order. */
#include <windows.h>
#include <io.h>
#define NATIVE_AUTH_FLOW_UNLINK _unlink
#else
#include <time.h>
#include <unistd.h>
#define NATIVE_AUTH_FLOW_UNLINK unlink
#endif

#define NATIVE_AUTH_FLOW_PASSWORD_MAX 256
#define NATIVE_AUTH_FLOW_CODE_LEN 6

/* Result of one credential request.  `password` is the exact value to submit
 * (password + verification code, or empty when cancelling); `response_type` is
 * storeservices' ResponseType: 2 submits the dialog's OK button, 0 cancels. */
typedef struct native_auth_flow_result {
    int needs_code;     /* the request advertised HSA2 verification */
    int code_requested; /* a code was asked for */
    int code_submitted; /* a well-formed code was appended */
    int cancelled;      /* answer with empty credentials */
    int challenge_count;
    int response_type;
    size_t password_len;
    char password[NATIVE_AUTH_FLOW_PASSWORD_MAX];
} native_auth_flow_result;

/* Verify-code entry: exactly six ASCII digits, as the dialog accepts. */
static inline int native_auth_flow_code_ok(const char *code) {
    size_t i;
    if (!code) return 0;
    for (i = 0; i < NATIVE_AUTH_FLOW_CODE_LEN; ++i)
        if (code[i] < '0' || code[i] > '9') return 0;
    return code[NATIVE_AUTH_FLOW_CODE_LEN] == '\0';
}

/* 1 when an answer without a code must be a cancellation rather than a
 * password-only submission.  Used by the callback and by the tests. */
static inline int native_auth_flow_must_cancel(int need_code, int have_credentials,
                                               const char *code) {
    if (!have_credentials) return 1;
    if (!need_code) return 0;
    return !native_auth_flow_code_ok(code);
}

/* Build the credential answer.
 *
 * have_credentials is false when the caller has no sign-in in progress (Apple
 * is re-asking mid-session).  code_provider is only consulted when the request
 * needs a code and credentials exist; it returns 1 with a six-digit code in
 * `buf`, or 0 when the code never arrived (timeout/cancel). */
static inline void native_auth_flow_build(native_auth_flow_result *out,
                                          const char *password,
                                          int have_credentials,
                                          int need_code,
                                          int (*code_provider)(void *userdata, int challenge,
                                                               char *buf, size_t capacity),
                                          void *userdata) {
    char code[NATIVE_AUTH_FLOW_CODE_LEN + 1];
    size_t len;

    memset(out, 0, sizeof(*out));
    memset(code, 0, sizeof(code));
    out->needs_code = need_code ? 1 : 0;
    out->response_type = 2;

    if (password) {
        strncpy(out->password, password, sizeof(out->password) - 1);
        out->password[sizeof(out->password) - 1] = '\0';
    } else {
        have_credentials = 0;
    }
    out->password_len = strlen(out->password);

    if (!have_credentials) {
        /* Cancelling: never submit stale credentials. */
        out->cancelled = 1;
        out->response_type = 0;
        out->password[0] = '\0';
        out->password_len = 0;
        return;
    }
    if (!need_code) return;

    out->challenge_count = 1;
    out->code_requested = 1;
    if (code_provider)
        code_provider(userdata, out->challenge_count, code, sizeof(code));
    if (native_auth_flow_must_cancel(need_code, have_credentials, code)) {
        /* No usable code.  A password-only answer here is another wrong attempt
         * at Apple, so cancel instead of submitting. */
        out->cancelled = 1;
        out->response_type = 0;
        out->password[0] = '\0';
        out->password_len = 0;
        memset(code, 0, sizeof(code));
        return;
    }

    len = out->password_len;
    if (len + NATIVE_AUTH_FLOW_CODE_LEN >= sizeof(out->password))
        len = sizeof(out->password) - NATIVE_AUTH_FLOW_CODE_LEN - 1;
    memcpy(out->password + len, code, NATIVE_AUTH_FLOW_CODE_LEN);
    out->password[len + NATIVE_AUTH_FLOW_CODE_LEN] = '\0';
    out->password_len = len + NATIVE_AUTH_FLOW_CODE_LEN;
    out->code_submitted = 1;
    memset(code, 0, sizeof(code));
}

/* Poll `<dir>/2fa.txt` for a verification code, delete it once read and return
 * 1 when a well-formed code arrived.  wrapper-manager writes that file after
 * the user answers its prompt, so the timeout is the manager's to enforce; this
 * returns 0 when the file never appeared or held something unusable. */
static inline int native_auth_flow_wait_code_file(const char *dir, int timeout_seconds,
                                                  int poll_ms, char *out, size_t capacity) {
    int waited_ms = 0;
    if (!dir || !out || capacity < NATIVE_AUTH_FLOW_CODE_LEN + 1) return 0;
    if (poll_ms <= 0) poll_ms = 250;
    for (;;) {
        char path[4096];
        FILE *fp;
        snprintf(path, sizeof(path), "%s/2fa.txt", dir);
        fp = fopen(path, "r");
        if (fp) {
            char code[NATIVE_AUTH_FLOW_CODE_LEN + 8];
            size_t got;
            memset(code, 0, sizeof(code));
            got = fread(code, 1, sizeof(code) - 1, fp);
            fclose(fp);
            NATIVE_AUTH_FLOW_UNLINK(path);
            if (got) {
                size_t i = 0;
                while (i < got && (code[i] == ' ' || code[i] == '\t' ||
                                   code[i] == '\n' || code[i] == '\r'))
                    ++i;
                memmove(code, code + i, got - i + 1);
                /* Managers write the code with a trailing newline; the code is
                 * the first six characters and everything after it must be
                 * whitespace or nothing at all. */
                if (native_auth_flow_code_ok(code)) {
                    memcpy(out, code, NATIVE_AUTH_FLOW_CODE_LEN + 1);
                    return 1;
                }
                {
                    size_t digits = 0;
                    while (code[digits] >= '0' && code[digits] <= '9' &&
                           digits < NATIVE_AUTH_FLOW_CODE_LEN)
                        ++digits;
                    if (digits == NATIVE_AUTH_FLOW_CODE_LEN) {
                        const char tail = code[NATIVE_AUTH_FLOW_CODE_LEN];
                        if (tail == '\0' || tail == '\n' || tail == '\r' ||
                            tail == ' ' || tail == '\t') {
                            code[NATIVE_AUTH_FLOW_CODE_LEN] = '\0';
                            memcpy(out, code, NATIVE_AUTH_FLOW_CODE_LEN + 1);
                            return 1;
                        }
                    }
                }
            }
            /* An unusable file is consumed, not retried: it is almost certainly
             * a truncated paste and re-reading it would spin. */
            return 0;
        }
        if (waited_ms >= timeout_seconds * 1000) return 0;
#ifdef _WIN32
        Sleep((DWORD)poll_ms);
#else
        {
            struct timespec ts;
            ts.tv_sec = poll_ms / 1000;
            ts.tv_nsec = (long)(poll_ms % 1000) * 1000000L;
            nanosleep(&ts, NULL);
        }
#endif
        waited_ms += poll_ms;
    }
}

#endif /* NATIVE_AUTH_FLOW_H */
