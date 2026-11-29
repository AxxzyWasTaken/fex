// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/HLE/SyscallHandler.h>

#include <cerrno>
#include <sys/mman.h>

namespace {
class OvercommitHandler final : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {};
  }
  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }

  void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) override {
    // Stands in for a lookup cache created on another thread right now. If it can get this range,
    // it marks the range as its own and this unmark then removes that mark, so its lazily committed
    // pages fault without being committed.
    auto Ptr = mmap(reinterpret_cast<void*>(Start), Length, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    if (Ptr == MAP_FAILED) {
      ReservedAtUnmark = errno == EEXIST;
    } else {
      munmap(Ptr, Length);
    }
  }

  bool ReservedAtUnmark {};
};
} // namespace

TEST_CASE("LookupCache - overcommit range is unmarked before it is released") {
  FEXCore::Config::Initialize();
  FEXCore::Config::Load();
  auto CTX = FEXCore::Context::Context::CreateNewContext(FEXCore::HostFeatures {});
  OvercommitHandler Handler;
  CTX->SetSyscallHandler(&Handler);

  delete new FEXCore::LookupCache(static_cast<FEXCore::Context::ContextImpl*>(CTX.get()));

  CHECK(Handler.ReservedAtUnmark);
  CTX.reset();
  FEXCore::Config::Shutdown();
}
