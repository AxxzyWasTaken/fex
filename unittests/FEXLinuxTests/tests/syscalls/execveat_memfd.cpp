#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <vector>

static std::vector<char> LoadFile(const char* Path) {
  int fd = open(Path, O_RDONLY);
  REQUIRE(fd != -1);

  struct stat st {};
  REQUIRE(fstat(fd, &st) != -1);

  std::vector<char> Result {};
  Result.resize(st.st_size);

  size_t DidRead {};
  do {
    auto Read = read(fd, Result.data() + DidRead, Result.size() - DidRead);

    if (Read == -1) {
      if (errno == EINTR || errno == EAGAIN) {
        continue;
      }
      REQUIRE(errno != 0);
    }

    DidRead += Read;
  } while (DidRead != st.st_size);

  return Result;
}

// Runs the FD's program in a child. Returns its exit code, or 128 + errno if it couldn't be started.
static int RunFD(int FD) {
  const pid_t Child = fork();
  REQUIRE(Child != -1);
  if (Child == 0) {
    const char* argv[] = {"tmp", nullptr};
    ::syscall(SYS_execveat, FD, "", argv, nullptr, AT_EMPTY_PATH);
    _exit(128 + errno);
  }

  int Status {};
  REQUIRE(waitpid(Child, &Status, 0) == Child);
  REQUIRE(WIFEXITED(Status));
  return WEXITSTATUS(Status);
}

TEST_CASE("execveat - memfd - MFD_CLOEXEC") {
  auto MapsFile = LoadFile("/usr/bin/true");
  REQUIRE(MapsFile.size() != 0);

  int fd = memfd_create("Anonymous", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  REQUIRE(fd != -1);

  size_t Written {};
  do {
    auto Wrote = write(fd, MapsFile.data() + Written, MapsFile.size() - Written);
    if (Wrote == -1) {
      if (errno == EINTR || errno == EAGAIN) {
        continue;
      }
      REQUIRE(errno != 0);
    }
    Written += Wrote;
  } while (Written != MapsFile.size());

  CHECK(RunFD(fd) == 0);
  close(fd);
}

// The interpreter opens the script through the FD, so the FD can't be close-on-exec.
TEST_CASE("execveat - memfd - script") {
  const char Script[] = "#!/bin/sh\nexit 42\n";
  const int fd = memfd_create("Script", 0);
  REQUIRE(fd != -1);
  REQUIRE(write(fd, Script, strlen(Script)) == static_cast<ssize_t>(strlen(Script)));

  CHECK(RunFD(fd) == 42);
  close(fd);
}
