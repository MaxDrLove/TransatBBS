# TransatBBS - build and test targets (GNU make, POSIX shell, bash for the tests)
CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -pthread -Wall -Wextra
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=all
UNAME   := $(shell uname -s)
PTYLIBS  = $(if $(filter Linux,$(UNAME)),-lutil,)

# Script engine (docs/TRANSAT-SCRIPT.md): Lua 5.4, vendored in third_party/lua.
# "make LUA=0" builds without it, like the single-file cc command.
LUA_DIR  = third_party/lua
LUA     ?= $(if $(wildcard $(LUA_DIR)/lua_one.c),1,0)
ifeq ($(LUA),1)
LUA_OBJ   = lua_one.o
LUA_FLAGS = -DTRANSAT_LUA -I$(LUA_DIR)/src
LUA_LIBS  = -lm
endif

all: transat_bbs

transat_bbs: transat_bbs.c $(LUA_OBJ)
	$(CC) $(CFLAGS) $(LUA_FLAGS) -o $@ transat_bbs.c $(LUA_OBJ) $(LUA_LIBS)

lua_one.o: $(LUA_DIR)/lua_one.c
	$(CC) -std=c99 -O2 -DLUA_USE_POSIX -c -o $@ $(LUA_DIR)/lua_one.c

selftest: transat_bbs
	./transat_bbs --selftest

test: selftest
	bash tests/loopback.sh ./transat_bbs

pty_drive: tests/pty_drive.c
	$(CC) -std=c11 -O2 -Wall -Wextra -o $@ tests/pty_drive.c $(PTYLIBS)

console-test: transat_bbs pty_drive
	bash tests/console.sh ./transat_bbs ./pty_drive

fuzz: tests/fuzz.c transat_bbs.c $(LUA_OBJ)
	$(CC) -std=c11 -O1 -g -pthread $(SANITIZE) -I. $(LUA_FLAGS) -o fuzzer tests/fuzz.c $(LUA_OBJ) $(LUA_LIBS)
	d=$$(mktemp -d) && cd $$d && $(CURDIR)/fuzzer 100000 && cd / && rm -rf $$d

interop: transat_bbs
	node tests/interop.js index.html ./transat_bbs

# hand-written primitives against OpenSSL (node:crypto) and the JavaScript core
crypto-diff: tests/crypto_harness.c transat_bbs.c
	$(CC) -std=c11 -O2 -pthread -I. -o crypto_harness tests/crypto_harness.c
	node tests/crypto_diff.js index.html ./crypto_harness

embed: transat_bbs
	./transat_bbs --selftest > selftest.txt
	node tools/embed.js index.html transat_bbs.c selftest.txt
	rm -f selftest.txt

check: test console-test fuzz interop crypto-diff

clean:
	rm -rf transat_bbs transat_bbs.exe pty_drive pty_drive.exe fuzzer fuzzer.exe crypto_harness crypto_harness.exe lua_one.o selftest.txt data_*

.PHONY: all selftest test console-test fuzz interop crypto-diff embed check clean
