// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::Allocator {
void InitializeAllocator(size_t PageSize);
// While the heaps are locked, no thread can start or end. The calling thread needs to have its heap already.
void LockHeaps();
void UnlockHeaps();
void LockBeforeFork(FEXCore::Core::InternalThreadState* Thread);
void UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child);
} // namespace FEXCore::Allocator
