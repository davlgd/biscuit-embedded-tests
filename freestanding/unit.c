#if __STDC_HOSTED__
#error "freestanding compilation required"
#endif
#if defined(TEST_CORTEX_M4) && !defined(__ARM_ARCH_7EM__)
#error "Armv7E-M required"
#elif defined(TEST_CORTEX_M33) && !defined(__ARM_ARCH_8M_MAIN__)
#error "Armv8-M Mainline required"
#elif defined(TEST_RV32IMAC) && (!defined(__riscv) || __riscv_xlen != 32)
#error "RV32 required"
#endif
#define BISCUIT_IMPLEMENTATION
#include <biscuit.h>
typedef char require_32_bit_pointers[sizeof(void *) == 4 ? 1 : -1];
