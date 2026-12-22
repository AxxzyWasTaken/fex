// SPDX-License-Identifier: MIT
#define NTDDI_VERSION 0x0A000005
#define WINAPI
#define WINBASEAPI

#include <cstdlib>
#include <cstdio>
#include <cstdint>
#include <cerrno>
#include <ntstatus.h>
#include <winternl.h>
#include <windows.h>
#include <processenv.h>
#include <FEXCore/Utils/WinRuntimeHelpers.h>
#include "../Priv.h"

DLLEXPORT_FUNC(HMODULE, GetModuleHandleA, (LPCSTR lpModuleName)) {
  ScopedUnicodeString ModuleName {lpModuleName};
  return GetModuleHandleW(ModuleName->Buffer);
}

DLLEXPORT_FUNC(HMODULE, GetModuleHandleW, (LPCWSTR lpModuleName)) {
  HMODULE Res = nullptr;
  UNICODE_STRING ModuleName = InitUnicodeString(lpModuleName);

  NTSTATUS Status = LdrGetDllHandle(nullptr, 0, &ModuleName, &Res);
  if (Status) {
    SetLastError(RtlNtStatusToDosError(Status));
    return nullptr;
  }
  return Res;
}

DLLEXPORT_FUNC(FARPROC, GetProcAddress, (HMODULE hModule, LPCSTR lpProcName)) {
  void* Res = nullptr;
  STRING ProcName = InitAnsiString(lpProcName);
  NTSTATUS Status = LdrGetProcedureAddress(hModule, &ProcName, 0, &Res);
  if (Status) {
    SetLastError(RtlNtStatusToDosError(Status));
    return nullptr;
  }
  return reinterpret_cast<FARPROC>(Res);
}

DLLEXPORT_FUNC(void, RaiseException, (DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments, CONST ULONG_PTR* lpArguments)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(WINBOOL, CloseHandle, (HANDLE hObject)) {
  return WinAPIReturn(NtClose(hObject));
}

DLLEXPORT_FUNC(WINBOOL, QueryPerformanceCounter, (LARGE_INTEGER * lpPerformanceCount)) {
  return RtlQueryPerformanceCounter(lpPerformanceCount);
}

DLLEXPORT_FUNC(WINBOOL, QueryPerformanceFrequency, (LARGE_INTEGER * lpFrequency)) {
  return RtlQueryPerformanceFrequency(lpFrequency);
}

DLLEXPORT_FUNC(void, GetSystemInfo, (LPSYSTEM_INFO lpSystemInfo)) {
  SYSTEM_BASIC_INFORMATION Info;

  if (NtQuerySystemInformation(SystemBasicInformation, &Info, sizeof(Info), nullptr)) {
    return;
  }

  *lpSystemInfo = SYSTEM_INFO {
    .wProcessorArchitecture = PROCESSOR_ARCHITECTURE_ARM64,
    .dwPageSize = Info.PhysicalPageSize,
    .lpMinimumApplicationAddress = reinterpret_cast<void*>(Info.LowestUserAddress),
    .lpMaximumApplicationAddress = reinterpret_cast<void*>(Info.HighestUserAddress),
    .dwActiveProcessorMask = Info.ActiveProcessors,
    .dwNumberOfProcessors = static_cast<BYTE>(Info.NumberOfProcessors),
    .dwProcessorType = 0,
    .dwAllocationGranularity = Info.AllocationGranularity,
    .wProcessorLevel = 0,
    .wProcessorRevision = 0,
  };
}

DLLEXPORT_FUNC(int, MultiByteToWideChar,
               (UINT CodePage, DWORD dwFlags, LPCCH lpMultiByteStr, int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar)) {
  uint32_t Size = 0;
  if (!FEXCore::WinRuntime::ValidateMultiByteToWideCharArgs(lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar, Size)) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  ULONG NeededBytes = 0;
  NTSTATUS Status = RtlMultiByteToUnicodeSize(&NeededBytes, lpMultiByteStr, Size);
  if (!NT_SUCCESS(Status)) {
    SetLastError(RtlNtStatusToDosError(Status));
    return 0;
  }
  if (!cchWideChar) {
    return static_cast<int>(NeededBytes / sizeof(wchar_t));
  }

  const uint64_t DstBytes = static_cast<uint64_t>(cchWideChar) * sizeof(wchar_t);
  if (DstBytes < NeededBytes) {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
  }

  ULONG Res = 0;
  Status = RtlMultiByteToUnicodeN(lpWideCharStr, static_cast<ULONG>(std::min<uint64_t>(DstBytes, UINT32_MAX)), &Res, lpMultiByteStr, Size);
  if (!NT_SUCCESS(Status)) {
    SetLastError(RtlNtStatusToDosError(Status));
    return 0;
  }
  return static_cast<int>(Res / sizeof(wchar_t));
}

DLLEXPORT_FUNC(int, WideCharToMultiByte,
               (UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte,
                LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar)) {
  uint32_t SizeW = 0;
  if (!FEXCore::WinRuntime::ValidateWideCharToMultiByteArgs(lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, SizeW)) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  ULONG NeededBytes = 0;
  NTSTATUS Status = RtlUnicodeToMultiByteSize(&NeededBytes, const_cast<wchar_t*>(lpWideCharStr), SizeW);
  if (!NT_SUCCESS(Status)) {
    SetLastError(RtlNtStatusToDosError(Status));
    return 0;
  }
  if (!cbMultiByte) {
    if (lpUsedDefaultChar) {
      *lpUsedDefaultChar = FALSE;
    }
    return static_cast<int>(NeededBytes);
  }

  if (static_cast<ULONG>(cbMultiByte) < NeededBytes) {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
  }

  ULONG Res = 0;
  Status = RtlUnicodeToMultiByteN(lpMultiByteStr, static_cast<ULONG>(cbMultiByte), &Res, lpWideCharStr, SizeW);
  if (!NT_SUCCESS(Status)) {
    SetLastError(RtlNtStatusToDosError(Status));
    return 0;
  }
  if (lpUsedDefaultChar) {
    *lpUsedDefaultChar = FALSE;
  }
  return static_cast<int>(Res);
}

DLLEXPORT_FUNC(DWORD, FormatMessageA,
               (DWORD dwFlags, const void* lpSource, DWORD dwMessageId, DWORD dwLanguageId, LPSTR lpBuffer, DWORD nSize, va_list* Arguments)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(DWORD, FormatMessageW,
               (DWORD dwFlags, const void* lpSource, DWORD dwMessageId, DWORD dwLanguageId, LPWSTR lpBuffer, DWORD nSize, va_list* Arguments)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(DWORD, GetLastError, ()) {
  return GetCurrentTEB()->LastErrorValue;
}

DLLEXPORT_FUNC(void, SetLastError, (DWORD dwErrCode)) {
  GetCurrentTEB()->LastErrorValue = dwErrCode;
}

DLLEXPORT_FUNC(LONG, RegOpenKeyExA, (HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult)) {
  if (hKey != HKEY_LOCAL_MACHINE) {
    UNIMPLEMENTED();
  }

  ScopedUnicodeString RootKey {"\\Registry\\Machine"};
  OBJECT_ATTRIBUTES ObjAttributes;
  InitializeObjectAttributes(&ObjAttributes, &*RootKey, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
  HKEY HKLM;
  NTSTATUS Status = NtOpenKeyEx(reinterpret_cast<HANDLE*>(&HKLM), MAXIMUM_ALLOWED, &ObjAttributes, 0);
  if (Status) {
    return RtlNtStatusToDosError(Status);
  }

  ScopedUnicodeString SubKey {lpSubKey};
  InitializeObjectAttributes(&ObjAttributes, &*SubKey, OBJ_CASE_INSENSITIVE, reinterpret_cast<HANDLE>(HKLM), nullptr);
  Status = NtOpenKeyEx(reinterpret_cast<HANDLE*>(phkResult), samDesired, &ObjAttributes, ulOptions);
  NtClose(HKLM);
  return RtlNtStatusToDosError(Status);
}

DLLEXPORT_FUNC(LONG, RegGetValueA, (HKEY hKey, LPCSTR lpSubKey, LPCSTR lpValue, DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData)) {
  if (lpSubKey || dwFlags) {
    UNIMPLEMENTED();
  }
  if (pvData && !pcbData) {
    return ERROR_INVALID_PARAMETER;
  }

  ScopedUnicodeString ValueName {lpValue};

  union {
    KEY_VALUE_PARTIAL_INFORMATION Info;
    uint8_t Buf[512];
  } StackData;
  KEY_VALUE_PARTIAL_INFORMATION* Info = &StackData.Info;
  void* HeapBuf = nullptr;
  ULONG OutSize = 0;

  NTSTATUS Status = NtQueryValueKey(hKey, &*ValueName, KeyValuePartialInformation, Info, sizeof(StackData), &OutSize);
  if ((Status == STATUS_BUFFER_OVERFLOW || Status == STATUS_BUFFER_TOO_SMALL) && OutSize > sizeof(StackData)) {
    HeapBuf = RtlAllocateHeap(GetProcessHeap(), 0, OutSize);
    if (!HeapBuf) {
      return ERROR_NOT_ENOUGH_MEMORY;
    }
    Info = reinterpret_cast<KEY_VALUE_PARTIAL_INFORMATION*>(HeapBuf);
    Status = NtQueryValueKey(hKey, &*ValueName, KeyValuePartialInformation, Info, OutSize, &OutSize);
  }

  auto Cleanup = [&]() {
    if (HeapBuf) {
      RtlFreeHeap(GetProcessHeap(), 0, HeapBuf);
    }
  };

  if (Status) {
    Cleanup();
    return RtlNtStatusToDosError(Status);
  }

  if (pdwType) {
    *pdwType = Info->Type;
  }

  if (pvData) {
    if (*pcbData < Info->DataLength) {
      *pcbData = Info->DataLength;
      Cleanup();
      return ERROR_MORE_DATA;
    }

    memcpy(pvData, Info->Data, Info->DataLength);
  }

  if (pcbData) {
    *pcbData = Info->DataLength;
  }

  Cleanup();
  return ERROR_SUCCESS;
}

DLLEXPORT_FUNC(LONG, RegCloseKey, (HKEY hKey)) {
  return RtlNtStatusToDosError(NtClose(hKey));
}

DLLEXPORT_FUNC(DWORD, GetActiveProcessorCount, (WORD group)) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(UINT, GetACP, ()) {
  UNIMPLEMENTED();
}

DLLEXPORT_FUNC(int, GetLocaleInfoEx, (LPCWSTR lpLocaleName, LCTYPE LCType, LPWSTR lpLCData, int cchData)) {
  UNIMPLEMENTED();
}
