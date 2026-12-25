# Engine tests: no admin rights, driver or network needed.
#   mingw32-make -j5 -C tests/engine CPREFIX= WINDIVERTHEADERS=../../deps/WinDivert-2.2.0-D/include
CPREFIX ?= x86_64-w64-mingw32-
WINDIVERTHEADERS ?= ../../deps/WinDivert-2.2.0-D/include
CC = $(CPREFIX)gcc
CFLAGS = -std=c99 -O1 -g -Wall -Wextra -I$(WINDIVERTHEADERS) -I../../src

PARTS = pure state failover cache

.PHONY: run helloseg recsplit $(PARTS) clean
run: helloseg recsplit $(PARTS)
helloseg: test_helloseg.exe
	./test_helloseg.exe
recsplit: test_recsplit.exe
	./test_recsplit.exe
$(PARTS): test_doh.exe
	./test_doh.exe $@

test_doh.exe: test_doh.c check.h ../../src/doh.c ../../src/doh.h ../../src/recsplit.c ../../src/recsplit.h
	$(CC) $(CFLAGS) test_doh.c ../../src/recsplit.c -o $@ -lws2_32 -lwinhttp -liphlpapi

test_helloseg.exe: test_helloseg.c check.h ../../src/helloseg.c ../../src/helloseg.h
	$(CC) $(CFLAGS) test_helloseg.c ../../src/helloseg.c -o $@

test_recsplit.exe: test_recsplit.c check.h ../../src/recsplit.c ../../src/recsplit.h ../../src/helloseg.c ../../src/helloseg.h
	$(CC) $(CFLAGS) test_recsplit.c ../../src/recsplit.c ../../src/helloseg.c -o $@

clean:
	-rm -f *.exe
