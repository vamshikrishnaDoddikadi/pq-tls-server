# =========================================================================
# PQ-TLS Server — Production Makefile
# =========================================================================
# Uses vendored liboqs from vendor/liboqs/ (architected by Vamshi Krishna).
# System OpenSSL (libssl-dev) is used via pkg-config / default paths.
# =========================================================================

PROJ     := $(shell pwd)
BUILDDIR := $(PROJ)/build

CC       := gcc
CFLAGS   := -std=c11 -Wall -Wextra -O2 -fPIC -fstack-protector-strong
CFLAGS   += -D_GNU_SOURCE
# Single source of truth for the version: CMakeLists.txt project(VERSION)
VERSION  := $(shell grep -m1 '^project' $(PROJ)/CMakeLists.txt | grep -o 'VERSION [0-9.]*' | cut -d' ' -f2)
CFLAGS   += -DPQ_TLS_SERVER_VERSION=\"$(VERSION)\"

# Vendor paths (liboqs only — OpenSSL comes from system libssl-dev)
# For local development, use symlinked vendor. For production, point to CI's vendor location.
OQS_INC     := $(PROJ)/vendor/liboqs/include
OQS_LIB     := $(PROJ)/vendor/liboqs/lib
ifneq ($(wildcard $(OQS_INC)/oqs/oqs.h),)
  # Vendor exists at default path
else
  $(warning liboqs not found in vendor/liboqs/ — set OQS_INC and OQS_LIB manually)
endif

INCLUDES := -I$(PROJ)/src/common \
            -I$(PROJ)/src/core \
            -I$(PROJ)/src/http \
            -I$(PROJ)/src/proxy \
            -I$(PROJ)/src/mgmt \
            -I$(PROJ)/src/metrics \
            -I$(PROJ)/src/security \
            -I$(PROJ)/src/benchmark \
            -I$(OQS_INC)

LDFLAGS  := -L$(OQS_LIB) -Wl,-rpath,$(OQS_LIB)
LIBS     := -lssl -lcrypto -loqs -lpthread -lm -ldl

# =========================================================================
# Source files
# =========================================================================

# The source lists are read from CMakeLists.txt, the single source of truth:
# cmake_list NAME = the .c files in its set(NAME ...) block, comments removed.
hash := \#
cmake_list = $(addprefix $(PROJ)/,$(shell sed -n '/^set($(1)$$/,/^)/{s/$(hash).*//;p}' \
               $(PROJ)/CMakeLists.txt | grep -o '[A-Za-z0-9_/.-]*\.c'))

COMMON_SRCS := $(call cmake_list,COMMON_SOURCES)
ALL_SRCS    := $(COMMON_SRCS) $(foreach l,CORE PROXY MGMT METRICS SECURITY BENCHMARK SERVER, \
                                 $(call cmake_list,$(l)_SOURCES))
ALL_OBJS    := $(patsubst $(PROJ)/%.c,$(BUILDDIR)/%.o,$(ALL_SRCS))

# Unit tests (pq-tls-tests); test_crypto_registry.c has its own main
TEST_SRCS     := $(call cmake_list,TEST_SOURCES)
TEST_MOD_SRCS := $(call cmake_list,LIBRARY_MODULE_SOURCES) \
                 $(call cmake_list,TEST_MODULE_SOURCES) \
                 $(COMMON_SRCS)
TEST_ALL_SRCS := $(TEST_SRCS) $(TEST_MOD_SRCS)
TEST_OBJS    := $(patsubst $(PROJ)/%.c,$(BUILDDIR)/%.o,$(TEST_ALL_SRCS))

# =========================================================================
# Targets
# =========================================================================

# Crypto-agility registry test sources
REGISTRY_TEST_SRCS := $(PROJ)/tests/test_crypto_registry.c
REGISTRY_TEST_MOD_SRCS := $(wildcard $(PROJ)/src/common/*.c) \
                          $(PROJ)/src/benchmark/bench_agility.c
REGISTRY_TEST_ALL := $(REGISTRY_TEST_SRCS) $(REGISTRY_TEST_MOD_SRCS)
REGISTRY_TEST_OBJS := $(patsubst $(PROJ)/%.c,$(BUILDDIR)/%.o,$(REGISTRY_TEST_ALL))
# Plugins for its loader tests: tests/plugins/test_plugin.c once per variant
PLUGIN_DIR := $(BUILDDIR)/test-plugins
PLUGINS    := $(patsubst %,$(PLUGIN_DIR)/%.so,$(shell sed -n 's/^set(PQ_TEST_PLUGIN_VARIANTS \(.*\))/\1/p' $(PROJ)/CMakeLists.txt))
$(BUILDDIR)/tests/test_crypto_registry.o: CFLAGS += -DPQ_TEST_PLUGIN_DIR=\"$(PLUGIN_DIR)\"

# Benchmark runner sources
BENCH_RUNNER_SRC := $(PROJ)/src/benchmark/bench_runner.c
BENCH_RUNNER_MOD := $(wildcard $(PROJ)/src/common/*.c) \
                    $(PROJ)/src/benchmark/bench_agility.c
BENCH_RUNNER_ALL := $(BENCH_RUNNER_SRC) $(BENCH_RUNNER_MOD)
BENCH_RUNNER_OBJS := $(patsubst $(PROJ)/%.c,$(BUILDDIR)/%.o,$(BENCH_RUNNER_ALL))

# HQC plugin (shared library)
HQC_PLUGIN_SRC := $(PROJ)/src/common/kem_hqc.c
HQC_PLUGIN_OBJ := $(BUILDDIR)/src/common/kem_hqc_plugin.o

.PHONY: all clean test server tests embed bench test-registry hqc-plugin

all: server tests

server: $(BUILDDIR)/bin/pq-tls-server

tests: $(BUILDDIR)/bin/pq-tls-tests

$(BUILDDIR)/bin/pq-tls-server: $(ALL_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "=== Built: pq-tls-server ==="

$(BUILDDIR)/bin/pq-tls-tests: $(TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "=== Built: pq-tls-tests ==="

$(BUILDDIR)/%.o: $(PROJ)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c -o $@ $<

test: tests
	@echo ""
	@echo "=== Running Test Suite ==="
	LD_LIBRARY_PATH=$(OQS_LIB) $(BUILDDIR)/bin/pq-tls-tests

clean:
	rm -rf $(BUILDDIR)

bench: $(BUILDDIR)/bin/bench_runner

$(BUILDDIR)/bin/bench_runner: $(BENCH_RUNNER_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS) -ldl
	@echo "=== Built: bench_runner ==="

test-registry: $(BUILDDIR)/bin/test_crypto_registry
	@echo ""
	@echo "=== Running Crypto-Agility Registry Tests ==="
	LD_LIBRARY_PATH=$(OQS_LIB) $(BUILDDIR)/bin/test_crypto_registry

$(BUILDDIR)/bin/test_crypto_registry: $(REGISTRY_TEST_OBJS) | $(PLUGINS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS) -ldl
	@echo "=== Built: test_crypto_registry ==="

$(PLUGIN_DIR)/%.so: $(PROJ)/tests/plugins/test_plugin.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(PROJ)/src/common -DPLUGIN_VARIANT_$* -shared -o $@ $<

hqc-plugin: $(BUILDDIR)/lib/pq_hqc_provider.so

$(BUILDDIR)/lib/pq_hqc_provider.so: $(HQC_PLUGIN_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -shared -o $@ $< $(LDFLAGS) -loqs
	@echo "=== Built: pq_hqc_provider.so (plugin) ==="

embed:
	bash $(PROJ)/tools/embed_assets.sh

help:
	@echo "Targets:"
	@echo "  all      Build server and tests"
	@echo "  server   Build pq-tls-server binary"
	@echo "  tests    Build test binary"
	@echo "  test     Build and run tests"
	@echo "  embed    Embed frontend assets into binary"
	@echo "  bench    Build benchmark runner"
	@echo "  test-registry  Build and run crypto-agility registry tests"
	@echo "  hqc-plugin     Build HQC plugin shared library"
	@echo "  clean    Remove build artifacts"
