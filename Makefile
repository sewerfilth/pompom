# Cross-compilation: include a toolchain file to override CC, AR, AS, etc.
# Usage: make TOOLCHAIN=../shared/toolchains/x86_64-linux.mk
ifdef TOOLCHAIN
  include $(TOOLCHAIN)
endif

ARCH ?= $(shell uname -m)

# Normalize host arch names
ifeq ($(ARCH),aarch64)
  ARCH := arm
endif
ifeq ($(ARCH),arm64)
  ARCH := arm
endif
ifeq ($(ARCH),i686)
  ARCH := x86_32
endif
ifeq ($(ARCH),i386)
  ARCH := x86_32
endif

# The SSE2 (XMM) cascade lives in its own TU and needs SSE2 codegen enabled.
# On x86-64 SSE2 is baseline (flag is a no-op); on 32-bit x86 it is NOT, so the
# flag is applied ONLY to accel_xmm.o — never to the baseline/scalar TUs, which
# must run on a non-SSE2 i686. Empty on non-x86 arches.
SSE2FLAG :=
ifeq ($(ARCH),x86_64)
  SSE2FLAG := -msse2
endif
ifeq ($(ARCH),x86_32)
  SSE2FLAG := -msse2
endif

# Toolchain defaults
CC      ?= cc
AR      ?= ar
CFLAGS  += -O2 -Wall -Wextra -Werror -Iinclude -MMD -MP
ARFLAGS := rcs

# Platform detection
UNAME_S := $(shell uname -s)

# OS=windows: cross-compile with a mingw-w64 toolchain, e.g.
#   make ARCH=x86_64 OS=windows CC=x86_64-w64-mingw32-gcc AR=x86_64-w64-mingw32-ar
#   make ARCH=x86_32 OS=windows CC=i686-w64-mingw32-gcc   AR=i686-w64-mingw32-ar
# src/store.c now has a Windows backend (win_posix.h + MoveFileEx/
# LockFileEx for atomic replace and advisory locking — see POMPOM-V2.md
# section 1/13), so chain.h/vault.h are real there too, not stubs.
# `make check`'s own targets (vault/chain/vault_bind/cage tests) still
# assume a native POSIX host to actually *run* on — this enables
# cross-compiling and linking them for Windows, verified separately
# (see POMPOM-V2.md) rather than through `make check` on a POSIX box.
OS ?= $(UNAME_S)

# Architecture-specific assembler setup (only when no toolchain override)
ifndef TOOLCHAIN
  ifeq ($(ARCH),arm)
    AS      := $(CC)
    ASFLAGS := -c
    ASM_EXT := S
    ifneq ($(UNAME_S),Darwin)
      ASFLAGS += -march=armv8-a+crypto
    endif
  else ifeq ($(ARCH),x86_64)
    AS      := nasm
    ASFLAGS := -f elf64 -Iasm/x86_64/
    ASM_EXT := asm
  else ifeq ($(ARCH),x86_32)
    AS      := nasm
    ASFLAGS := -f elf32
    ASM_EXT := asm
    CFLAGS  += -m32
  else
    $(error Unsupported ARCH=$(ARCH). Use arm, x86_64, or x86_32)
  endif

  # macOS overrides (only for native builds, not cross-compilation)
  ifeq ($(UNAME_S),Darwin)
    ifeq ($(ARCH),x86_64)
      ASFLAGS := -f macho64 -DMACOS -Iasm/x86_64/
    else ifeq ($(ARCH),x86_32)
      ASFLAGS := -f macho32 -DMACOS
    endif
  endif

  # Windows (mingw-w64 cross-compile): nasm's PE/COFF object formats.
  # x64_abi.inc's FUNC macro (asm/x86_64/) already emits a Win64-ABI
  # thunk under -DWIN64; x86_32's DECL macros already underscore-prefix
  # symbols under -DWIN32 (MS cdecl name decoration, same convention
  # macho32 already uses for the same reason).
  ifeq ($(OS),windows)
    ifeq ($(ARCH),x86_64)
      ASFLAGS := -f win64 -DWIN64 -Iasm/x86_64/
    else ifeq ($(ARCH),x86_32)
      ASFLAGS := -f win32 -DWIN32
    endif
    CFLAGS += -D_WIN32_WINNT=0x0600
    # ws2_32 (compat.h's WSAStartup/socket calls) and bcrypt
    # (proto.c's BCryptGenRandom) replace what MSVC's `#pragma comment
    # (lib, ...)` would auto-link; mingw's gcc frontend doesn't act on
    # that pragma, so link explicitly. Must come after the objects that
    # reference them (GNU ld is single-pass over libraries), so this is
    # appended at the end of each link command, not folded into CFLAGS.
    LDLIBS += -lws2_32 -lbcrypt
  endif
endif

# FUZZ=1: the instrumented build that `make fuzz` uses
ifdef FUZZ
  CFLAGS += -g -O1 -Wno-error -fno-sanitize-recover=all -fsanitize=fuzzer-no-link,address,undefined
endif

# Sources
ASM_SRC := $(wildcard asm/$(ARCH)/*.$(ASM_EXT))
C_SRC   := $(wildcard src/*.c)

# Objects
BUILDDIR := build/$(ARCH)$(if $(filter windows,$(OS)),-windows,)
ASM_OBJ  := $(patsubst asm/$(ARCH)/%.$(ASM_EXT),$(BUILDDIR)/%.o,$(ASM_SRC))
C_OBJ    := $(patsubst src/%.c,$(BUILDDIR)/%.o,$(C_SRC))
OBJS     := $(ASM_OBJ) $(C_OBJ)

TARGET := $(BUILDDIR)/libpompom.a

# The beacon library: a receive point that never sees the root key. It shares
# only the set wire format and the hash with libpompom.
BEACON_LIB := $(BUILDDIR)/libpompom_beacon.a
BEACON_OBJ := $(BUILDDIR)/beacon.o $(BUILDDIR)/setwire.o $(filter %/ct_eq.o,$(ASM_OBJ))
B3_OBJ     := $(BUILDDIR)/blake3.o $(filter %/b3_core.o,$(ASM_OBJ))
CHAIN_BIN  := $(BUILDDIR)/pompom_chain_test

# Test / bench
TEST_BIN := $(BUILDDIR)/pompom_bench

# Examples
HOST_BIN   := $(BUILDDIR)/pompom_host
CLIENT_BIN := $(BUILDDIR)/pompom_client
RUNNER_BIN := $(BUILDDIR)/pompom_beacon_runner

# Stress / pentest
STRESS_BIN := $(BUILDDIR)/pompom_stress

B3_BIN := $(BUILDDIR)/pompom_blake3

.PHONY: all clean test stress examples blake3 chain check fuzz fuzz-bins

all: $(TARGET) $(BEACON_LIB)

examples: $(HOST_BIN) $(CLIENT_BIN) $(BUILDDIR)/pompom_chain_example $(RUNNER_BIN)

$(BUILDDIR)/pompom_chain_example: examples/chain.c $(TARGET) $(BEACON_LIB) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $< $(TARGET) $(BEACON_LIB) $(LDLIBS)


blake3: $(B3_BIN)
	./$(B3_BIN)

$(B3_BIN): test/blake3_test.c test/blake3_vectors.h $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

stress: $(STRESS_BIN)
	./$(STRESS_BIN)

$(STRESS_BIN): test/stress.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

$(HOST_BIN): examples/host.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

$(CLIENT_BIN): examples/client.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): test/bench.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

$(TARGET): $(OBJS) $(BUILDDIR)/setwire.o | $(BUILDDIR)
	rm -f $@
	$(AR) $(ARFLAGS) $@ $^

$(BEACON_LIB): $(BEACON_OBJ) $(B3_OBJ) | $(BUILDDIR)
	rm -f $@
	$(AR) $(ARFLAGS) $@ $^

$(BUILDDIR)/%.o: beacon/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# its own build of chain.c + store.c, with the crash-injection hook
$(CHAIN_BIN): test/chain_test.c src/chain.c src/store.c $(TARGET) $(BEACON_LIB) | $(BUILDDIR)
	$(CC) $(CFLAGS) -Isrc -DPOMPOM_CHAIN_TESTING -o $@ test/chain_test.c src/chain.c src/store.c $(BEACON_LIB) $(TARGET) -lpthread $(LDLIBS)

VAULT_BIN := $(BUILDDIR)/pompom_vault_test
$(VAULT_BIN): test/vault_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

vault: $(VAULT_BIN)
	./$(VAULT_BIN)

VAULT_BIND_BIN := $(BUILDDIR)/pompom_vault_bind_test
$(VAULT_BIND_BIN): test/vault_bind_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) -lpthread $(LDLIBS)

vault_bind: $(VAULT_BIND_BIN)
	./$(VAULT_BIND_BIN)

CAGE_BIN := $(BUILDDIR)/pompom_cage_test
$(CAGE_BIN): test/cage_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

cage: $(CAGE_BIN)
	./$(CAGE_BIN)

SECURITY_BIN := $(BUILDDIR)/pompom_security_test
$(SECURITY_BIN): test/security_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

security: $(SECURITY_BIN)
	./$(SECURITY_BIN)

CHURN_BIN := $(BUILDDIR)/pompom_churn_test
$(CHURN_BIN): test/churn_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

churn: $(CHURN_BIN)
	./$(CHURN_BIN)

KEYCARD_BIN := $(BUILDDIR)/pompom_keycard_test
$(KEYCARD_BIN): test/keycard_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

keycard: $(KEYCARD_BIN)
	./$(KEYCARD_BIN)

RATCHET_MARKER_BIN := $(BUILDDIR)/pompom_ratchet_marker_test
$(RATCHET_MARKER_BIN): test/ratchet_marker_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

ratchet_marker: $(RATCHET_MARKER_BIN)
	./$(RATCHET_MARKER_BIN)

LINEAGE_BIN := $(BUILDDIR)/pompom_lineage_test
$(LINEAGE_BIN): test/lineage_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

lineage: $(LINEAGE_BIN)
	./$(LINEAGE_BIN)

ACCESS_TOKEN_BIN := $(BUILDDIR)/pompom_access_token_test
$(ACCESS_TOKEN_BIN): test/access_token_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

access_token: $(ACCESS_TOKEN_BIN)
	./$(ACCESS_TOKEN_BIN)

ACCESS_HANDSHAKE_BIN := $(BUILDDIR)/pompom_access_handshake_test
$(ACCESS_HANDSHAKE_BIN): test/access_handshake_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

access_handshake: $(ACCESS_HANDSHAKE_BIN)
	./$(ACCESS_HANDSHAKE_BIN)

FABRIC_BIN := $(BUILDDIR)/pompom_fabric_test
$(FABRIC_BIN): test/fabric_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

fabric: $(FABRIC_BIN)
	./$(FABRIC_BIN)

CADENCE_BIN := $(BUILDDIR)/pompom_cadence_test
$(CADENCE_BIN): test/cadence_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

cadence: $(CADENCE_BIN)
	./$(CADENCE_BIN)

BLAKE3_MASKED_BIN := $(BUILDDIR)/pompom_blake3_masked_test
$(BLAKE3_MASKED_BIN): test/blake3_masked_test.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

blake3_masked: $(BLAKE3_MASKED_BIN)
	./$(BLAKE3_MASKED_BIN)

CLI_BIN := $(BUILDDIR)/pompom
$(CLI_BIN): cli/pompom_cli.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET) $(LDLIBS)

cli: $(CLI_BIN)

chain: $(CHAIN_BIN)
	./$(CHAIN_BIN)

check: blake3 test chain vault vault_bind cage security churn keycard ratchet_marker lineage access_token access_handshake fabric cadence blake3_masked largefile beacon_proc stress cli

$(BUILDDIR)/%.o: asm/$(ARCH)/%.$(ASM_EXT) | $(BUILDDIR)
	$(AS) $(ASFLAGS) -o $@ $<

# SSE2 (XMM) cascade TU — compiled with -msse2 (x86 only; empty elsewhere).
# Explicit target overrides the generic src/%.c rule below.
$(BUILDDIR)/accel_xmm.o: src/accel_xmm.c | $(BUILDDIR)
	$(CC) $(CFLAGS) $(SSE2FLAG) -c -o $@ $<

$(BUILDDIR)/%.o: src/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILDDIR):
	mkdir -p $@

clean:
	rm -rf build/

# libFuzzer harnesses (clang, Linux). Then: ./build/<arch>-fuzz/fuzz_<name> <corpus dir>
FUZZERS := codec dgram net set
fuzz:
	$(MAKE) ARCH=$(ARCH) CC=clang BUILDDIR=build/$(ARCH)-fuzz FUZZ=1 fuzz-bins

fuzz-bins: $(addprefix $(BUILDDIR)/fuzz_,$(FUZZERS))

$(BUILDDIR)/fuzz_%: fuzz/%.c fuzz/guard.h $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -fsanitize=fuzzer -o $@ $< $(TARGET) $(LDLIBS)

$(BUILDDIR)/fuzz_dgram: src/dgram.c

# Header dependencies (struct layouts are shared across TUs — a stale object
# built against an old header silently corrupts memory).
-include $(C_OBJ:.o=.d) $(BEACON_OBJ:.o=.d)

LARGEFILE_BIN := $(BUILDDIR)/pompom_largefile_test
$(LARGEFILE_BIN): test/largefile_test.c src/largefile.c $(TARGET) $(BEACON_LIB) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ test/largefile_test.c src/largefile.c $(BEACON_LIB) $(TARGET) $(LDLIBS)

largefile: $(LARGEFILE_BIN)
	./$(LARGEFILE_BIN)

$(RUNNER_BIN): tools/beacon_runner.c $(BEACON_LIB) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $< $(BEACON_LIB) $(LDLIBS)

PROC_BIN := $(BUILDDIR)/pompom_beacon_proc_test
$(PROC_BIN): test/beacon_proc_test.c src/beacon_proc.c src/chain.c src/store.c $(TARGET) $(BEACON_LIB) | $(BUILDDIR)
	$(CC) $(CFLAGS) -Isrc -DPOMPOM_CHAIN_TESTING -DRUNNER_PATH=\"$(RUNNER_BIN)\" \
	    -o $@ test/beacon_proc_test.c src/beacon_proc.c src/chain.c src/store.c $(BEACON_LIB) $(TARGET) -lpthread $(LDLIBS)

beacon_proc: $(RUNNER_BIN) $(PROC_BIN)
	./$(PROC_BIN)
