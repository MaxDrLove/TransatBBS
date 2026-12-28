# Lua 5.4.9 (vendored)

The optional script engine of TransatBBS ([docs/TRANSAT-SCRIPT.md](../../docs/TRANSAT-SCRIPT.md))
is [Lua](https://www.lua.org/) 5.4.9, © 1994–2026 Lua.org, PUC-Rio, under
the MIT licence (see [LICENSE](LICENSE)).

- `src/` is an **unmodified** copy of the `src/` directory of
  `lua-5.4.9.tar.gz` from <https://www.lua.org/ftp/>, without the two
  stand-alone programs `lua.c` and `luac.c`.
  SHA-256 of the archive:
  `2335b6c582a52654f94612bf10d2f4672805d05329aa6568b1d8cd9e5c6fb8e6`.
- `lua_one.c` builds the interpreter as one translation unit, the way
  `onelua.c` does in the Lua repository. It leaves out the `io`, `package`
  and `debug` libraries, which the script engine never opens.

Nothing here is needed to build TransatBBS without scripts:

```sh
cc -std=c11 -O2 -pthread -Wall -Wextra -o transat_bbs transat_bbs.c
```

With scripts (this is what `make` does):

```sh
cc -std=c99 -O2 -DLUA_USE_POSIX -c -o lua_one.o third_party/lua/lua_one.c
cc -std=c11 -O2 -pthread -Wall -Wextra -DTRANSAT_LUA -Ithird_party/lua/src \
   -o transat_bbs transat_bbs.c lua_one.o -lm
```
