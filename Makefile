# bulk-stage BOF -- single-syscall VA enumeration + PSS clone extraction.

NAME    := bulk_stage
SRC     := bulk-stage.c
COMMON  := ../common

CC      := C:/msys64/mingw64/bin/x86_64-w64-mingw32-gcc
STRIP   := C:/msys64/mingw64/bin/objcopy
OBJDUMP := C:/msys64/mingw64/bin/objdump
STRINGS := C:/msys64/mingw64/bin/strings

CFLAGS  := -I$(COMMON) -Os -DWIN64 -DBOF \
           -fno-jump-tables -fno-asynchronous-unwind-tables \
           -Wall -Wextra -Wno-unused-function -Wno-unused-parameter

all: $(NAME).x64.o

$(NAME).x64.o: $(SRC)
	$(CC) $(CFLAGS) -c -o $@ $(SRC)
	$(STRIP) --strip-unneeded $@

# Standalone test exe (links ntdll for Nt* API stubs via import lib).
test: $(SRC)
	$(CC) -I$(COMMON) -g -O0 -DTEST -o $(NAME).exe $(SRC) $(COMMON)/beacon_stubs.c -lntdll

# Verify no CRT helper relocations and no sensitive strings.
verify: $(NAME).x64.o
	@echo "--- CRT helper relocation check ---"
	@$(OBJDUMP) -r $(NAME).x64.o | grep -E '__chkstk_ms|__udivdi3|__divdi3|__u?moddi3' \
	  && echo "WARNING: CRT helper relocation present" || echo "OK: no CRT helper relocations"
	@echo "--- .rdata string check ---"
	@$(OBJDUMP) -s -j .rdata $(NAME).x64.o 2>/dev/null || echo "(no .rdata section)"
	@echo "--- DFR symbol check ---"
	@$(OBJDUMP) -t $(NAME).x64.o | grep -iE 'NTDLL\$$|KERNEL32\$$|KERNELBASE\$$|ADVAPI32\$$' \
	  && echo "WARNING: DFR symbols found" || echo "OK: no DFR symbols"
	@echo "--- sensitive string check ---"
	@$(STRINGS) $(NAME).x64.o | grep -iE 'ntdll|kernel32|kernelbase|advapi|NtAlloc|NtWrite|NtProtect|NtCreate|NtMap|NtOpen|NtRead|NtFlush|NtSet|NtQuery|NtClose|PssNt|NtPss' \
	  && echo "WARNING: sensitive strings found" || echo "OK: no sensitive strings"

clean:
	rm -f *.o *.exe

.PHONY: all test verify clean
