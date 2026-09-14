#ifndef POMPOM_PTIME_H
#define POMPOM_PTIME_H

/* Internal: monotonic milliseconds. Not part of the public API. */

#include <stdint.h>

#ifdef _WIN32
  #include <windows.h>
#elif defined(__APPLE__)
  #include <mach/mach_time.h>
#else
  #include <time.h>
#endif

static inline uint64_t pp_now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#elif defined(__APPLE__)
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) mach_timebase_info(&tb);
    return mach_absolute_time() * tb.numer / tb.denom / 1000000;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

/* Remaining ms until deadline (-1 deadline = forever → -1). */
static inline int pp_remaining_ms(int64_t deadline) {
    if (deadline < 0) return -1;
    int64_t left = deadline - (int64_t)pp_now_ms();
    return left > 0 ? (int)left : 0;
}

static inline int64_t pp_deadline(int timeout_ms) {
    return timeout_ms < 0 ? -1 : (int64_t)pp_now_ms() + timeout_ms;
}

#endif
