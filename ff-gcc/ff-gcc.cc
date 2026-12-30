// ff-gcc <target-dir> <compiler args...>
//
// Compiler wrapper used as CC for the LKL build. Objects whose output path is
// under <target-dir> (e.g. fs/ntfs3/) get AFL-style edge coverage through
// -fsanitize-coverage=trace-pc; the callback lives in kafl-llvm-rt.o.
// Everything else is compiled unchanged. KASAN is enabled kernel-wide by the
// LKL kernel config, so no sanitizer flags are added here any more.
//
// (The original wrapper switched to clang 6 + a legacy LLVM pass for the target
// directory; neither can build a 7.x kernel.)
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <err.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
  if (argc < 3) errx(1, "[usage] %s [dir] compiler-args...", argv[0]);
  const char *dir = argv[1];
  bool target = false, compile = false;
  for (int i = 2; i < argc; i++) {
    if (!strcmp(argv[i], "-c")) compile = true;
    if (!strcmp(argv[i], "-o") && i + 1 < argc && strstr(argv[i + 1], dir)) target = true;
  }
  const char *cc = getenv("FF_CC");
  std::vector<char *> args;
  args.push_back(strdup(cc ? cc : "gcc"));
  for (int i = 2; i < argc; i++) args.push_back(argv[i]);
  if (target && compile) args.push_back(strdup("-fsanitize-coverage=trace-pc"));
  args.push_back(NULL);
  execvp(args[0], args.data());
  err(1, "execvp %s", args[0]);
}
