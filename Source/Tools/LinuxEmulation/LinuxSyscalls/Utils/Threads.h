// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/fextl/deque.h>
#include <FEXCore/fextl/memory.h>

#include <cstddef>

namespace FEXCore::Threads {
class Thread;
}

namespace FEX::HLE {
struct ThreadStateObject;
}

namespace FEX::LinuxEmulation::Threads {
/**
 * @brief Size of the stack that this interface creates.
 */
constexpr size_t STACK_SIZE = 8 * 1024 * 1024;
// Stack pool handling
struct StackPoolItem {
  void* Ptr;
  size_t Size;
};

struct DeadStackPoolItem {
  void* Ptr;
  size_t Size;
  bool ReadyToBeReaped;
};

class StackTracker final : public FEXCore::Allocator::FEXAllocOperators {
public:
  void* AllocateStackObject();
  bool* AddStackToDeadPool(void* Ptr);
  void AddStackToLivePool(void* Ptr);
  void RemoveStackFromLivePool(void* Ptr);

  void DeallocateStackObjectImmediately(void* Ptr);

  [[noreturn]]
  void DeallocateStackObjectAndExit(void* Ptr, int Status);

  bool TryLockBeforeFork();
  void UnlockAfterFork(bool Child);
  // Call this in the child, before UnlockAfterFork.
  void CleanupAfterFork_PThread();

  void Shutdown();

private:
  FEXCore::ForkableUniqueMutex DeadStackPoolMutex {};
  FEXCore::ForkableUniqueMutex LiveStackPoolMutex {};

  fextl::deque<DeadStackPoolItem> DeadStackPool {};
  fextl::deque<StackPoolItem> LiveStackPool {};
};

/**
 * @brief Locks the stack pools, so that a fork can't copy them while another thread changes them.
 *
 * @return false if another thread uses them. It might wait for a lock that the caller holds, like the one of the allocator.
 */
[[nodiscard]]
bool TryLockBeforeFork();
void UnlockAfterFork(bool Child);

/**
 * @brief Allocates a stack object from the internally managed stack pool.
 */
void* AllocateStackObject();

/**
 * @brief Deallocates a stack from the internally managed stack pool.
 *
 * Will not free the memory immediately, instead saving for reuse temporarily to solve race conditions on stack usage while stack tears down.
 *
 * @param Ptr The stack base from `AllocateStackObject`
 * @param Status The status to pass to the exit syscall.
 */
[[noreturn]]
void DeallocateStackObjectAndExit(void* Ptr, int Status);

void* GetStackBase(FEXCore::Threads::Thread* ThreadObject);

[[noreturn]]
void LongjumpDeallocateAndExit(FEX::HLE::ThreadStateObject* ThreadObject, int Status);

/**
 * @brief Registers thread creation handlers with FEXCore.
 */
fextl::unique_ptr<StackTracker> SetupThreadHandlers();

/**
 * @brief Cleans up any remaining stack objects in the pools.
 */
void Shutdown(fextl::unique_ptr<StackTracker> STracker);
} // namespace FEX::LinuxEmulation::Threads
