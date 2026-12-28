/* Lua 5.4.9 in one translation unit, for the optional script engine of
 * TransatBBS (-DTRANSAT_LUA). Same construction as onelua.c of the Lua
 * repository: the core, the auxiliary library and the libraries the script
 * engine opens (base, coroutine, math, os, string, table, utf8). The io,
 * package and debug libraries are left out on purpose.
 *   cc -std=c99 -O2 -DLUA_USE_POSIX -c third_party/lua/lua_one.c
 * The files under src/ are an unmodified copy of the lua-5.4.9 distribution
 * (without lua.c and luac.c). See README.md and LICENSE in this directory. */
#include "src/lprefix.h"

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* setup for luaconf.h */
#define LUA_CORE
#define LUA_LIB
#define ltable_c
#define lvm_c
#include "src/luaconf.h"

/* internal symbols stay inside this file */
#undef LUAI_FUNC
#undef LUAI_DDEC
#undef LUAI_DDEF
#define LUAI_FUNC static
#define LUAI_DDEC(def) /* empty */
#define LUAI_DDEF static

/* core */
#include "src/lzio.c"
#include "src/lctype.c"
#include "src/lopcodes.c"
#include "src/lmem.c"
#include "src/lundump.c"
#include "src/ldump.c"
#include "src/lstate.c"
#include "src/lgc.c"
#include "src/llex.c"
#include "src/lcode.c"
#include "src/lparser.c"
#include "src/ldebug.c"
#include "src/lfunc.c"
#include "src/lobject.c"
#include "src/ltm.c"
#include "src/lstring.c"
#include "src/ltable.c"
#include "src/ldo.c"
#include "src/lvm.c"
#include "src/lapi.c"

/* auxiliary library */
#include "src/lauxlib.c"

/* standard libraries opened by the script engine */
#include "src/lbaselib.c"
#include "src/lcorolib.c"
#include "src/lmathlib.c"
#include "src/loslib.c"
#include "src/lstrlib.c"
#include "src/ltablib.c"
#include "src/lutf8lib.c"