# TransatBBS - build and test targets (GNU make, POSIX shell, bash for the tests)
CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -pthread -Wall -Wextra
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=all
UNAME   := $(shell uname -s)
PTYLIBS  = $(if $(filter Linux,$(UNAME)),-lutil,)

all: transat_bbs

transat_bbs: transat_bbs.c
	$(CC) $(CFLAGS) -o $@ transat_bbs.c

selftest: transat_bbs
	./transat_bbs --selftest

test: selftest
	bash tests/loopback.sh ./transat_bbs

pty_drive: tests/pty_drive.c
	$(CC) -std=c11 -O2 -Wall -Wextra -o $@ tests/pty_drive.c $(PTYLIBS)

console-test: transat_bbs pty_drive
	bash tests/console.sh ./transat_bbs ./pty_drive

fuzz: tests/fuzz.c transat_bbs.c
	$(CC) -std=c11 -O1 -g -pthread $(SANITIZE) -I. -o fuzzer tests/fuzz.c
	d=$$(mktemp -d) && cd $$d && $(CURDIR)/fuzzer 100000 && cd / && rm -rf $$d

interop: transat_bbs
	node tests/interop.js index.html ./transat_bbs

embed: transat_bbs
	./transat_bbs --selftest > selftest.txt
	node tools/embed.js index.html transat_bbs.c selftest.txt
	rm -f selftest.txt

check: test console-test fuzz interop

clean:
	rm -rf transat_bbs transat_bbs.exe pty_drive pty_drive.exe fuzzer fuzzer.exe selftest.txt data_*

.PHONY: all selftest test console-test fuzz interop embed check clean
