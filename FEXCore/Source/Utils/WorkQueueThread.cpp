// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/WorkQueueThread.h>
#include <FEXCore/Utils/LogManager.h>

namespace FEXCore {

WorkQueueThread::WorkQueueThread(FEXCore::Threads::Flags ThreadFlags, const char* ThreadName) {
  Thread = FEXCore::Threads::Thread::Create(ThreadEntry, this, ThreadFlags, ThreadName);
}

WorkQueueThread::~WorkQueueThread() {
  {
    std::unique_lock lk {Mutex};
    Stop = true;
  }
  CV.notify_one();

  if (Thread && Thread->joinable()) {
    Thread->join(nullptr);
  }
}

void WorkQueueThread::QueueWork(fextl::unique_ptr<WorkItem> Work) {
  {
    std::unique_lock lk {Mutex};
    Queue.push_back(std::move(Work));
  }
  CV.notify_one();
}

void WorkQueueThread::Pause() {
  std::unique_lock lk {Mutex};
  ++Pauses;
  IdleCV.wait(lk, [this] { return !Running; });
}

void WorkQueueThread::Resume() {
  {
    std::unique_lock lk {Mutex};
    LOGMAN_THROW_A_FMT(Pauses != 0, "WorkQueueThread resumed without a pause");
    --Pauses;
  }
  CV.notify_one();
}

void WorkQueueThread::ThreadProc() {
  std::unique_lock lk {Mutex};
  while (true) {
    CV.wait(lk, [this] { return Stop || (Pauses == 0 && !Queue.empty()); });
    if (Queue.empty()) {
      // nothing to do? must be stopping
      LOGMAN_THROW_A_FMT(Stop, "WorkQueueThread wakes up empty but no Stop?");
      return;
    }

    auto Work = std::move(Queue.front());
    Queue.pop_front();
    Running = true;
    lk.unlock();

    Work->Run();
    // Destroying the item frees memory, which a fork must not interrupt either.
    Work.reset();

    lk.lock();
    Running = false;
    IdleCV.notify_all();
  }
}

} // namespace FEXCore
