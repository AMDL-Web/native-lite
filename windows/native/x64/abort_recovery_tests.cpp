// abort_recovery_tests.cpp — how a guest abort can be caught on Windows x64.
//
// The FairPlay libraries are bionic binaries: an SVError escaping a call makes
// their libc++ terminate handler call abort(), which the libhybris hook table
// forwards to the host.  That has to become a recoverable failure instead of
// process death.  Three candidate mechanisms, tested here without the guest:
//
//   hook       — the guest abort() reaches a host hook
//                (hybris_set_guest_abort_hook) that jumps back with
//                __builtin_longjmp.  This is what guard.cpp uses.
//   msvcrt     — signal(SIGABRT) handler that jumps with setjmp/longjmp.
//   crtsignal  — signal(SIGABRT) handler that jumps with __builtin_longjmp.
//
// A VirtualAlloc'd code page stands in for a guest frame: it has no PE
// exception directory, exactly like an Android ELF image mapped by libhybris,
// so any mechanism that needs to *unwind* fails here the way it fails in the
// real runtime.
//
// Expected results (asserted by running with no arguments):
//   hook       recovers, repeatedly, on the main thread and on a worker thread
//   msvcrt     dies: MSVCRT's longjmp unwinds and cannot cross a guest frame
//   crtsignal  recovers once, then dies: the CRT marks SIGABRT as "being
//              handled" until the handler returns, so the second abort() skips
//              the handler and takes the fastfail path (0xC0000409)
//
// Exit code 0 = all three behaved as documented.

#include <cstdio>
#include <cstring>
#include <csignal>
#include <cstdlib>
#include <csetjmp>
#include <string>
#include <windows.h>
#include <pthread.h>

namespace {

struct GuestStub {
    void *mem = nullptr;
    // mov rax, imm64 ; sub rsp,0x28 ; call rax ; add rsp,0x28 ; ret
    explicit GuestStub(void *fn) {
        unsigned char code[] = {
            0x48,0xB8, 0,0,0,0,0,0,0,0,
            0x48,0x83,0xEC,0x28,
            0xFF,0xD0,
            0x48,0x83,0xC4,0x28,
            0xC3
        };
        memcpy(&code[2], &fn, 8);
        mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        memcpy(mem, code, sizeof(code));
        FlushInstructionCache(GetCurrentProcess(), mem, sizeof(code));
    }
    int call() { return ((int (*)(void))mem)(); }
};

GuestStub *g_stub;
GuestStub *g_abort_stub;          // calls the host entry point the hook would call
GuestStub *g_raise_stub;          // calls abort() directly (CRT signal modes)

void *g_jmp[5];
jmp_buf g_msvcrt_jmp;
volatile int g_valid = 0;
volatile int g_recoveries = 0;
bool g_use_msvcrt = false;
bool g_use_signal = false;

// The host-side entry point: what hybris_set_guest_abort_hook() installs.
void guest_abort_entry()
{
    if (g_valid) {
        g_valid = 0;
        g_recoveries++;
        __builtin_longjmp(g_jmp, 1);
    }
    fprintf(stderr, "[abort-test] abort with no recovery point\n");
    fflush(stderr);
    abort();
}

// The CRT signal route, for comparison.
void on_signal(int)
{
    if (g_valid) {
        g_valid = 0;
        g_recoveries++;
        if (g_use_msvcrt) longjmp(g_msvcrt_jmp, 1);
        __builtin_longjmp(g_jmp, 1);
    }
    fprintf(stderr, "[abort-test] SIGABRT with no recovery point\n");
    fflush(stderr);
    signal(SIGABRT, SIG_DFL);
    raise(SIGABRT);
    ExitProcess(3);
}

// One armed call into the "guest".  Returns true when it aborted and recovered.
bool run_once()
{
    if (g_use_signal) {
        if (g_use_msvcrt) {
            if (setjmp(g_msvcrt_jmp) != 0) return true;
        } else {
            if (__builtin_setjmp(g_jmp) != 0) return true;
        }
        g_valid = 1;
        g_raise_stub->call();
    } else {
        if (__builtin_setjmp(g_jmp) != 0) return true;
        g_valid = 1;
        g_abort_stub->call();
    }
    g_valid = 0;
    return false;
}

void *thread_body(void *)
{
    return (void *)(intptr_t)(run_once() ? 1 : 0);
}

int run_mode(const char *mode)
{
    g_use_msvcrt = strcmp(mode, "msvcrt") == 0;
    g_use_signal = g_use_msvcrt || strcmp(mode, "crtsignal") == 0;
    if (g_use_signal) signal(SIGABRT, on_signal);
    g_stub = new GuestStub((void *)&abort);
    g_abort_stub = new GuestStub((void *)&guest_abort_entry);
    g_raise_stub = g_stub;

    // Two recoveries on the main thread: the second one is the regression this
    // test exists for (the CRT signal route survives only the first).
    for (int i = 0; i < 2; i++) {
        if (!run_once()) {
            fprintf(stderr, "[abort-test] %s: cycle %d did not abort\n", mode, i + 1);
            return 1;
        }
    }
    pthread_t th;
    if (pthread_create(&th, nullptr, thread_body, nullptr) != 0) {
        fprintf(stderr, "[abort-test] %s: pthread_create failed\n", mode);
        return 1;
    }
    void *res = nullptr;
    pthread_join(th, &res);
    if ((intptr_t)res != 1) {
        fprintf(stderr, "[abort-test] %s: worker-thread recovery failed\n", mode);
        return 1;
    }
    printf("{\"mode\":\"%s\",\"recovered\":true,\"recoveries\":%d}\n", mode, (int)g_recoveries);
    fflush(stdout);
    return 0;
}

// Runs this executable with one argument; returns its exit code.
int run_child(const char *exe, const char *mode, DWORD *exit_code)
{
    std::string cmd = std::string("\"") + exe + "\" " + mode;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(nullptr, &cmd[0], nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        fprintf(stderr, "[abort-test] CreateProcess failed for %s (%lu)\n", mode, GetLastError());
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    *exit_code = code;
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc >= 2) return run_mode(argv[1]);

    char exe[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);

    int hook_rc = run_mode("hook");
    printf("{\"mode\":\"hook\",\"recovered\":%s}\n", hook_rc == 0 ? "true" : "false");

    DWORD msvcrt_exit = 0, crtsignal_exit = 0;
    int s1 = run_child(exe, "msvcrt", &msvcrt_exit);
    int s2 = run_child(exe, "crtsignal", &crtsignal_exit);
    printf("{\"mode\":\"msvcrt\",\"spawned\":%s,\"exitCode\":%lu,\"died\":%s}\n",
           s1 == 0 ? "true" : "false", (unsigned long)msvcrt_exit,
           (s1 == 0 && msvcrt_exit != 0) ? "true" : "false");
    printf("{\"mode\":\"crtsignal\",\"spawned\":%s,\"exitCode\":%lu,\"died\":%s}\n",
           s2 == 0 ? "true" : "false", (unsigned long)crtsignal_exit,
           (s2 == 0 && crtsignal_exit != 0) ? "true" : "false");

    bool ok = hook_rc == 0 && s1 == 0 && msvcrt_exit != 0 && s2 == 0 && crtsignal_exit != 0;
    printf("{\"abortRecovery\":\"%s\",\"hookRepeats\":%s,\"msvcrtDies\":%s,\"crtsignalDiesOnSecond\":%s}\n",
           ok ? "pass" : "fail", hook_rc == 0 ? "true" : "false",
           (s1 == 0 && msvcrt_exit != 0) ? "true" : "false",
           (s2 == 0 && crtsignal_exit != 0) ? "true" : "false");
    return ok ? 0 : 1;
}
