# lkl.h relied on stdint/stddef being pulled in transitively by the generated uapi headers.
for p in ["tools/lkl/include/lkl.h","tools/lkl/include/lkl_host.h"]:
    s=open(p).read()
    if "#include <stdint.h>" not in s:
        i=s.index("\n",s.index("#define _LKL"))+1
        s=s[:i]+"\n#include <stddef.h>\n#include <stdint.h>\n"+s[i:]
        open(p,"w").write(s)
