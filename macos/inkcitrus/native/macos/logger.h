#pragma once
#include <cstdio>

#define LOG_WARN(...)                  \
    do {                               \
        std::fprintf(stderr, "warn: ");\
        std::fprintf(stderr, __VA_ARGS__);\
        std::fprintf(stderr, "\n");    \
    } while (0)
#define LOG_INFO(...) \
    do {              \
    } while (0)
#define LOG_DEBUG(...) \
    do {               \
    } while (0)
#define LOG_ERROR(...)                  \
    do {                                \
        std::fprintf(stderr, "error: ");\
        std::fprintf(stderr, __VA_ARGS__);\
        std::fprintf(stderr, "\n");     \
    } while (0)
