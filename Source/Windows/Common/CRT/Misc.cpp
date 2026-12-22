// SPDX-License-Identifier: MIT
#define _SECIMP
#define _CRTIMP
#include <cstdlib>
#include <cstdint>
#include <unistd.h>
#include <wchar.h>
#include <windef.h>
#include <winternl.h>
#include <winbase.h>
#include <FEXCore/Utils/WinRuntimeHelpers.h>
#include "../Priv.h"

namespace {
char* Env;
char** EnvArray;
} // namespace

namespace {
void InitEnv() {
  RtlAcquirePebLock();
  auto* Peb = NtCurrentTeb()->ProcessEnvironmentBlock;
  auto* ProcessParams = Peb ? reinterpret_cast<RTL_USER_PROCESS_PARAMETERS64*>(Peb->ProcessParameters) : nullptr;
  const wchar_t* EnvW = ProcessParams ? reinterpret_cast<const wchar_t*>(ProcessParams->Environment) : nullptr;

  uint32_t SizeW = 0;
  DWORD Size = 0;
  if (FEXCore::WinRuntime::MeasureUtf16EnvironmentBytes(EnvW, SizeW) && SizeW > 0) {
    if (!NT_SUCCESS(RtlUnicodeToMultiByteSize(&Size, const_cast<wchar_t*>(EnvW), SizeW))) {
      Size = 0;
    }
  }

  // Always allocate at least 2 NUL bytes so Env is safely double-NUL terminated.
  Env = reinterpret_cast<char*>(RtlAllocateHeap(GetProcessHeap(), 0, static_cast<size_t>(Size) + 2));
  if (Env) {
    ULONG Written = 0;
    if (Size > 0 && NT_SUCCESS(RtlUnicodeToMultiByteN(Env, Size, &Written, EnvW, SizeW))) {
      Env[Written] = '\0';
      Env[Written + 1] = '\0';
    } else {
      Env[0] = '\0';
      Env[1] = '\0';
    }
  }

  size_t EnvCount = 0;
  if (Env) {
    char* It = Env;
    while (*It) {
      EnvCount++;
      It += strlen(It) + 1;
    }
  }

  EnvArray = reinterpret_cast<char**>(RtlAllocateHeap(GetProcessHeap(), 0, (EnvCount + 1) * sizeof(char*)));
  if (EnvArray) {
    if (Env) {
      char* It = Env;
      for (size_t i = 0; i < EnvCount; i++) {
        EnvArray[i] = It;
        It += strlen(It) + 1;
      }
    }
    EnvArray[EnvCount] = nullptr;
  }

  RtlReleasePebLock();
}

__attribute__((used, section(".CRT$FEXB"))) void (*_InitEnv)(void) = InitEnv;
} // namespace

DLLEXPORT_FUNC(char***, __p__environ, ()) {
  return &EnvArray;
}

char* getenv(const char* VarName) {
  return const_cast<char*>(FEXCore::WinRuntime::LookupEnvValue(Env, VarName));
}

int atexit(void (*)(void)) {
  return 0;
}

#pragma push_macro("abort")
#undef abort
void abort(void) {
  UNIMPLEMENTED();
}
#pragma pop_macro("abort")

int getpid(void) {
  return static_cast<int>(GetCurrentProcessId());
}

void exit(int _Code) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(void, _assert, (const char* message, const char* file, unsigned line)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(
  uintptr_t, _beginthreadex,
  (void* security, unsigned stack_size, unsigned(__stdcall* start_address)(void*), void* arglist, unsigned initflag, unsigned* thrdaddr)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(int*, __sys_nerr, (void)) {
  UNIMPLEMENTED();
}
