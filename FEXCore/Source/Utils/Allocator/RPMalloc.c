// SPDX-License-Identifier: MIT
// Built in place of rpmalloc.c, which has no functions for the lock that every thread takes when it starts or ends.
#include <rpmalloc/rpmalloc.c>

void FEX_rpmalloc_lock_heaps(void) {
  heap_lock_acquire();
}

void FEX_rpmalloc_unlock_heaps(void) {
  heap_lock_release();
}
