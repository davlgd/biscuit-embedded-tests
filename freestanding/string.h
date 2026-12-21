/* Compile-only declarations for the entire C runtime used by biscuit.h. */
#ifndef BISCUIT_TEST_STRING_H
#define BISCUIT_TEST_STRING_H
#include <stddef.h>

int memcmp(const void *, const void *, size_t);
void *memcpy(void *restrict, const void *restrict, size_t);
void *memset(void *, int, size_t);

#endif
