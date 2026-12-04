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
endif

# KEY32ONLY=1 builds a library that refuses the 8-byte compatibility mode
ifdef KEY32ONLY
  CFLAGS += -DPOMPOM_REQUIRE_KEY32
endif

# FUZZ=1: the instrumented build that `make fuzz` uses
ifdef FUZZ
  CFLAGS += -g -O1 -Wno-error -fno-sanitize-recover=all -fsanitize=fuzzer-no-link,address,undefined
endif

# Sources
ASM_SRC := $(wildcard asm/$(ARCH)/*.$(ASM_EXT))
C_SRC   := $(wildcard src/*.c)

# Objects
BUILDDIR := build/$(ARCH)
ASM_OBJ  := $(patsubst asm/$(ARCH)/%.$(ASM_EXT),$(BUILDDIR)/%.o,$(ASM_SRC))
C_OBJ    := $(patsubst src/%.c,$(BUILDDIR)/%.o,$(C_SRC))
OBJS     := $(ASM_OBJ) $(C_OBJ)

TARGET := $(BUILDDIR)/libpompom.a

# Test / bench
TEST_BIN := $(BUILDDIR)/pompom_bench

# Examples
HOST_BIN   := $(BUILDDIR)/pompom_host
CLIENT_BIN := $(BUILDDIR)/pompom_client

# Stress / pentest
STRESS_BIN := $(BUILDDIR)/pompom_stress

B3_BIN := $(BUILDDIR)/pompom_blake3

.PHONY: all clean test stress examples blake3 key32only key32only-run fuzz fuzz-bins

all: $(TARGET)

examples: $(HOST_BIN) $(CLIENT_BIN)

blake3: $(B3_BIN)
	./$(B3_BIN)

$(B3_BIN): test/blake3_test.c test/blake3_vectors.h $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

stress: $(STRESS_BIN)
	./$(STRESS_BIN)

$(STRESS_BIN): test/stress.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

$(HOST_BIN): examples/host.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

$(CLIENT_BIN): examples/client.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): test/bench.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

$(TARGET): $(OBJS) | $(BUILDDIR)
	$(AR) $(ARFLAGS) $@ $^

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

# The 32-byte-only build, in its own directory so the objects never mix
key32only:
	$(MAKE) ARCH=$(ARCH) BUILDDIR=build/$(ARCH)-key32 KEY32ONLY=1 key32only-run

key32only-run: $(BUILDDIR)/pompom_key32only
	./$<

$(BUILDDIR)/pompom_key32only: test/key32only.c $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O2 -o $@ $< $(TARGET)

# libFuzzer harnesses (clang, Linux). Then: ./build/<arch>-fuzz/fuzz_<name> <corpus dir>
FUZZERS := codec dgram net
fuzz:
	$(MAKE) ARCH=$(ARCH) CC=clang BUILDDIR=build/$(ARCH)-fuzz FUZZ=1 fuzz-bins

fuzz-bins: $(addprefix $(BUILDDIR)/fuzz_,$(FUZZERS))

$(BUILDDIR)/fuzz_%: fuzz/%.c fuzz/guard.h $(TARGET) | $(BUILDDIR)
	$(CC) $(CFLAGS) -fsanitize=fuzzer -o $@ $< $(TARGET)

$(BUILDDIR)/fuzz_dgram: src/dgram.c

# Header dependencies (struct layouts are shared across TUs — a stale object
# built against an old header silently corrupts memory).
-include $(C_OBJ:.o=.d)
