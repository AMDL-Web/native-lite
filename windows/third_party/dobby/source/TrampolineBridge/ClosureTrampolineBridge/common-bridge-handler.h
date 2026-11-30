#ifndef CLOSURE_TRAMPOLINE_COMMON_HANDLER_H
#define CLOSURE_TRAMPOLINE_COMMON_HANDLER_H

#include "dobby_internal.h"

#include "Interceptor.h"
#include "TrampolineBridge/ClosureTrampolineBridge/AssemblyClosureTrampoline.h"

extern "C" {
void intercept_routing_common_bridge_handler(RegisterContext *ctx, ClosureTrampolineEntry *entry);

/* The generated x64 closure bridge always passes arguments in rdi/rsi.  On
 * Windows the C++ compiler uses rcx/rdx by default, so route through an
 * explicit SysV-ABI adapter instead of calling the handler directly. */
#if defined(__x86_64__) || defined(_M_X64)
__attribute__((sysv_abi)) void closure_bridge_sysv_dispatch(RegisterContext *ctx, ClosureTrampolineEntry *entry);
#endif
}

void get_routing_bridge_next_hop(RegisterContext *ctx, void *address);

void set_routing_bridge_next_hop(RegisterContext *ctx, void *address);

#endif