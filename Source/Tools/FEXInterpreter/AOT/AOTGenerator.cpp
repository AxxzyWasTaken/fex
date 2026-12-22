// SPDX-License-Identifier: MIT
#include "Common/CPUInfo.h"

#include "ELFCodeLoader.h"
#include "Linux/Utils/ELFContainer.h"

#include <FEXCore/Core/Context.h>
#include <FEXCore/Utils/InterpreterAOTHelpers.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/vector.h>
#include <FEXHeaderUtils/Syscalls.h>

#include <algorithm>
#include <cstddef>
#include <limits>
#include <span>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <thread>

namespace FEX::AOT {
void AOTGenSection(FEXCore::Context::Context* CTX, ELFCodeLoader::LoadedSection& Section) {
  // Make sure this section is executable, non-wrapping, and big enough
  if (!Section.Executable || Section.Size < 16 || Section.Base > std::numeric_limits<uintptr_t>::max() - Section.Size) {
    return;
  }

  fextl::set<uintptr_t> InitialBranchTargets;

  // Load the ELF again with symbol parsing this time
  ELFLoader::ELFContainer container {Section.Filename, "", true};

  // Add symbols to the branch targets list
  container.AddSymbols([&](ELFLoader::ELFSymbol* sym) {
    const auto Destination = FEXCore::Utils::InterpreterAOT::CheckedAddAddress(Section.ElfBase, sym->Address);
    if (!Destination || !FEXCore::Utils::InterpreterAOT::IsAddressInSection(*Destination, Section.Base, Section.Size)) {
      return; // outside of current section, unlikely to be real code
    }

    InitialBranchTargets.insert(*Destination);
  });

  LogMan::Msg::IFmt("Symbol seed: {}", InitialBranchTargets.size());

  // Add unwind entries to the branch target list
  container.AddUnwindEntries([&](uintptr_t Entry) {
    const auto Destination = FEXCore::Utils::InterpreterAOT::CheckedAddAddress(Section.ElfBase, Entry);
    if (!Destination || !FEXCore::Utils::InterpreterAOT::IsAddressInSection(*Destination, Section.Base, Section.Size)) {
      return; // outside of current section, unlikely to be real code
    }

    InitialBranchTargets.insert(*Destination);
  });

  LogMan::Msg::IFmt("Symbol + Unwind seed: {}", InitialBranchTargets.size());

  // Scan the executable section and try to find function entries
  for (size_t Offset = 0; Offset < (Section.Size - 16); Offset++) {
    uint8_t* pCode = (uint8_t*)(Section.Base + Offset);

    // Possible CALL <disp32>
    if (const auto Destination =
          FEXCore::Utils::InterpreterAOT::DecodeRelativeCallTarget(reinterpret_cast<uintptr_t>(pCode), std::span<const uint8_t, 5>(pCode, 5))) {
      // Require 2 trailing bytes in-section before inspecting DestinationPtr[0..1].
      if (!FEXCore::Utils::InterpreterAOT::IsAddressInSection(*Destination, Section.Base, Section.Size, 2)) {
        continue; // outside of current section, unlikely to be real code
      }

      const auto* DestinationPtr = reinterpret_cast<const uint8_t*>(*Destination);
      if (DestinationPtr[0] == 0 && DestinationPtr[1] == 0) {
        continue; // add al, [rax], unlikely to be real code
      }

      InitialBranchTargets.insert(*Destination);
    }

    // endbr64 marker marks an indirect branch destination
    if (pCode[0] == 0xf3 && pCode[1] == 0x0f && pCode[2] == 0x1e && pCode[3] == 0xfa) {
      InitialBranchTargets.insert((uintptr_t)pCode);
    }
  }

  uint64_t SectionMaxAddress = Section.Base + Section.Size;

  std::atomic<int> counter = 0;
  FEXCore::Utils::InterpreterAOT::AOTWorkQueue WorkQueue(Section.Base, Section.Size);
  WorkQueue.Seed(InitialBranchTargets);
  InitialBranchTargets.clear();

  fextl::vector<std::thread> ThreadPool;

  // This code is tricky to refactor so it doesn't allocate memory through glibc.
  FEXCore::Allocator::YesIKnowImNotSupposedToUseTheGlibcAllocator glibc;
  const size_t Cores = std::max<size_t>(1, FEX::CPUInfo::CalculateNumberOfCPUs());
  for (size_t i = 0; i < Cores; i++) {
    std::thread thd([&WorkQueue, CTX, &counter, SectionMaxAddress]() {
      // Set the priority of the thread so it doesn't overwhelm the system when running in the background
      setpriority(PRIO_PROCESS, FHU::Syscalls::gettid(), 19);

      // Setup thread - Each compilation thread uses its own backing FEX thread
      auto Thread = CTX->CreateThread();
      fextl::set<uint64_t> ExternalBranchesLocal;
      CTX->ConfigureAOTGen(Thread, &ExternalBranchesLocal, SectionMaxAddress);

      uint64_t BranchTarget {};
      while (WorkQueue.WaitAndPop(BranchTarget)) {
        // Compile entrypoint
        counter++;
        CTX->CompileRIP(Thread, BranchTarget);

        WorkQueue.CompleteAndEnqueue(ExternalBranchesLocal);
        ExternalBranchesLocal.clear();
      }

      // All entrypoints processed, cleanup this thread
      CTX->DestroyThread(Thread);
      // This thread is now getting abandoned. Disable glibc allocator checking so glibc can safely cleanup its internal allocations.
      FEXCore::Allocator::YesIKnowImNotSupposedToUseTheGlibcAllocator::HardDisable();
    });

    // Add to the thread pool
    ThreadPool.push_back(std::move(thd));
  }

  // Make sure all threads are finished
  for (auto& Thread : ThreadPool) {
    Thread.join();
  }

  ThreadPool.clear();

  LogMan::Msg::IFmt("\nAll Done: {}", counter.load());
}
} // namespace FEX::AOT
