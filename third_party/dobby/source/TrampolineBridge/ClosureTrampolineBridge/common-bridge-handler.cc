
#include "logging/logging.h"

#include "TrampolineBridge/ClosureTrampolineBridge/common-bridge-handler.h"

#if defined(__x86_64__) || defined(_M_X64)
extern "C" __attribute__((sysv_abi, noinline)) void closure_bridge_sysv_dispatch(RegisterContext *ctx,
                                                                                  ClosureTrampolineEntry *entry) {
  intercept_routing_common_bridge_handler(ctx, entry);
}
#endif

PUBLIC void intercept_routing_common_bridge_handler(RegisterContext *ctx, ClosureTrampolineEntry *entry) {
  DLOG(0, "Catch common bridge handler, carry data: %p, carry handler: %p", (HookEntry *)entry->carry_data,
       entry->carry_handler);

  typedef void (*intercept_routing_handler_t)(RegisterContext * ctx, ClosureTrampolineEntry * entry);
  intercept_routing_handler_t routing_handler = (intercept_routing_handler_t)entry->carry_handler;

#if __APPLE__
#if __has_feature(ptrauth_calls)
  routing_handler =
      (typeof(routing_handler))__builtin_ptrauth_sign_unauthenticated((void *)routing_handler, ptrauth_key_asia, 0);
#endif
#endif

  routing_handler(ctx, entry);
  return;
}
