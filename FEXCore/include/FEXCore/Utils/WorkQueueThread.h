// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/Threads.h>
#include <FEXCore/fextl/deque.h>
#include <FEXCore/fextl/memory.h>

#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace FEXCore {

class WorkQueueThread {
public:
  // destroyed after Run()
  struct WorkItem {
    virtual ~WorkItem() = default;
    virtual void Run() = 0;
  };

  WorkQueueThread(FEXCore::Threads::Flags Flags = {}, const char* ThreadName = nullptr);
  ~WorkQueueThread();

  void QueueWork(fextl::unique_ptr<WorkItem> Work);

  // Waits for the running item to finish and holds back the next one until Resume, so that a fork can't copy the state of a
  // half-done item. Items can still be queued. Several threads can pause at once. Each must call Resume once.
  // Destroying the queue still finishes all items.
  void Pause();
  void Resume();

private:
  // static function for the ::Thread to refer to
  static void* ThreadEntry(void* Self) {
    static_cast<WorkQueueThread*>(Self)->ThreadProc();
    return nullptr;
  }
  void ThreadProc();

  std::mutex Mutex;
  std::condition_variable CV;
  std::condition_variable IdleCV;
  fextl::deque<fextl::unique_ptr<WorkItem>> Queue;
  bool Stop = false;
  uint32_t Pauses = 0;
  bool Running = false;

  fextl::unique_ptr<FEXCore::Threads::Thread> Thread;
};
} // namespace FEXCore
