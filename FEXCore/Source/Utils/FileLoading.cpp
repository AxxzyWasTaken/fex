// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/FileLoading.h>

#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <span>
#include <unistd.h>
#ifdef _WIN32
#include <fstream>
#endif

namespace FEXCore::FileLoading {

#ifndef _WIN32
static ssize_t PReadNoIntr(int FD, void* Buf, size_t Count, off_t Offset) {
  ssize_t Read;
  do {
    Read = pread(FD, Buf, Count, Offset);
  } while (Read == -1 && errno == EINTR);
  return Read;
}

template<typename T>
static bool LoadFileImpl(T& Data, const fextl::string& Filepath, size_t FixedSize) {
  Data.clear();
  int FD = open(Filepath.c_str(), O_RDONLY);

  if (FD == -1) {
    return false;
  }

  size_t FileSize {};
  if (FixedSize == 0) {
    struct stat buf {};
    if (fstat(FD, &buf) == 0 && buf.st_size > 0) {
      FileSize = static_cast<size_t>(buf.st_size);
    }
  } else {
    FileSize = FixedSize;
  }

  size_t CurrentOffset = 0;
  ssize_t Read = 0;
  bool LoadedFile {};
  if (FileSize) {
    // File size is known upfront
    Data.resize(FileSize);
    size_t Remaining = FileSize;
    while (CurrentOffset != FileSize && (Read = PReadNoIntr(FD, &Data.at(CurrentOffset), Remaining, static_cast<off_t>(CurrentOffset))) > 0) {
      CurrentOffset += static_cast<size_t>(Read);
      Remaining -= static_cast<size_t>(Read);
    }

    LoadedFile = CurrentOffset == FileSize && Read != -1;
    if (!LoadedFile) {
      Data.clear();
    }
  } else {
    // The file is either empty or its size is unknown (e.g. procfs data).
    // Try reading in chunks instead
    constexpr size_t READ_SIZE = 4096;
    Data.resize(READ_SIZE);

    while ((Read = PReadNoIntr(FD, &Data.at(CurrentOffset), READ_SIZE, static_cast<off_t>(CurrentOffset))) > 0) {
      CurrentOffset += static_cast<size_t>(Read);
      if ((CurrentOffset + READ_SIZE) > Data.size()) {
        Data.resize(CurrentOffset + READ_SIZE);
      }
    }

    if (Read == -1) {
      Data.clear();
      close(FD);
      return false;
    }

    // Final resize to ensure there is no garbage data past the end.
    Data.resize(CurrentOffset);

    LoadedFile = true;
  }
  close(FD);
  return LoadedFile;
}

ssize_t LoadFileToBuffer(const fextl::string& Filepath, std::span<char> Buffer) {
  int FD = open(Filepath.c_str(), O_RDONLY);

  if (FD == -1) {
    return -1;
  }

  ssize_t Read = PReadNoIntr(FD, Buffer.data(), Buffer.size(), 0);
  close(FD);
  return Read;
}

#else
template<typename T>
static bool LoadFileImpl(T& Data, const fextl::string& Filepath, size_t FixedSize) {
  Data.clear();
  std::ifstream f(Filepath.c_str(), std::ios::binary | std::ios::ate);
  if (f.fail()) {
    return false;
  }
  size_t ReadSize = FixedSize;
  if (ReadSize == 0) {
    const auto Pos = f.tellg();
    if (Pos < 0) {
      return false;
    }
    ReadSize = static_cast<size_t>(Pos);
  }
  f.seekg(0, std::ios::beg);
  Data.resize(ReadSize);
  if (ReadSize == 0) {
    return true;
  }
  f.read(Data.data(), static_cast<std::streamsize>(ReadSize));
  if (static_cast<size_t>(f.gcount()) != ReadSize) {
    Data.clear();
    return false;
  }
  return true;
}

ssize_t LoadFileToBuffer(const fextl::string& Filepath, std::span<char> Buffer) {
  std::ifstream f(Filepath.c_str(), std::ios::binary);
  if (!f.is_open()) {
    return -1;
  }
  if (Buffer.empty()) {
    return 0;
  }
  f.read(Buffer.data(), static_cast<std::streamsize>(Buffer.size()));
  return static_cast<ssize_t>(f.gcount());
}

#endif

bool LoadFile(fextl::vector<char>& Data, const fextl::string& Filepath, size_t FixedSize) {
  return LoadFileImpl(Data, Filepath, FixedSize);
}

bool LoadFile(fextl::string& Data, const fextl::string& Filepath, size_t FixedSize) {
  return LoadFileImpl(Data, Filepath, FixedSize);
}

} // namespace FEXCore::FileLoading
