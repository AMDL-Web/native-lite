#pragma once
#include "native_auth.h"
#include <string>

struct NativeTokens { std::string storefront, developer, user; };

std::string normalize_native_storefront(const std::string& raw);
bool native_account_tokens(void* library, uintptr_t base, NativeShared context, NativeTokens& result);
bool save_native_tokens(const char* directory, const NativeTokens& tokens);
bool save_native_account_name(const std::string& directory, const std::string& username);
