# =========================================================================
# PQ-TLS Server — Post-Quantum TLS Termination Reverse Proxy
# Production Architecture v2.0
# =========================================================================

cmake_minimum_required(VERSION 3.16)
project(pq-tls-server VERSION 2.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# =========================================================================
# Compiler Flags
# =========================================================================

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wpedantic")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wformat=2 -Wformat-security")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-protector-strong")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_FORTIFY_SOURCE=2")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fPIC")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_GNU_SOURCE")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-deprecated-declarations")

set(CMAKE_C_FLAGS_DEBUG "-g -O0 -DDEBUG")
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -fsanitize=address,undefined")
    set(CMAKE_EXE_LINKER_FLAGS_DEBUG "${CMAKE_EXE_LINKER_FLAGS_DEBUG} -fsanitize=address,undefined")
endif()

set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")

# =========================================================================
# Dependencies
# =========================================================================

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

# OpenSSL >= 3.5 implements the hybrid ML-KEM TLS groups natively; older
# versions need oqs-provider at runtime (see scripts/build-deps.sh).
# Distributions backport security fixes without changing the version
# number, so keep the system OpenSSL package updated rather than relying on
# a version check here.
if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.5")
    message(STATUS "OpenSSL ${OPENSSL_VERSION}: native ML-KEM TLS groups available")
else()
    message(STATUS "OpenSSL ${OPENSSL_VERSION}: PQ TLS groups require oqs-provider at runtime")
endif()

# liboqs — prefer vendored build, then fall back to system paths
find_library(OQS_LIBRARY NAMES oqs
    PATHS ${CMAKE_SOURCE_DIR}/vendor/liboqs/lib
    NO_DEFAULT_PATH
)
if(NOT OQS_LIBRARY)
    find_library(OQS_LIBRARY NAMES oqs)
endif()

find_path(OQS_INCLUDE_DIR NAMES oqs/oqs.h
    PATHS ${CMAKE_SOURCE_DIR}/vendor/liboqs/include
    NO_DEFAULT_PATH
)
if(NOT OQS_INCLUDE_DIR)
    find_path(OQS_INCLUDE_DIR NAMES oqs/oqs.h)
endif()

if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
    message(STATUS "liboqs: ${OQS_LIBRARY}")
    message(STATUS "liboqs include: ${OQS_INCLUDE_DIR}")
else()
    message(FATAL_ERROR "liboqs not found. Install liboqs or set OQS_LIBRARY/OQS_INCLUDE_DIR.")
endif()

message(STATUS "OpenSSL: ${OPENSSL_VERSION}")

# A liboqs outside the compiler's default library directories (normally the
# vendored build) is installed next to the server, in <prefix>/lib, and the
# installed binary finds it there through RUNPATH $ORIGIN/../lib. Both must
# be set before the targets are created.
get_filename_component(OQS_LIBRARY_DIR "${OQS_LIBRARY}" DIRECTORY)
get_filename_component(OQS_LIBRARY_DIR "${OQS_LIBRARY_DIR}" REALPATH)
set(PQ_BUNDLE_LIBOQS OFF)
if(OQS_LIBRARY MATCHES "\\.so" AND NOT OQS_LIBRARY_DIR IN_LIST CMAKE_C_IMPLICIT_LINK_DIRECTORIES)
    set(PQ_BUNDLE_LIBOQS ON)
endif()
set(CMAKE_INSTALL_RPATH "$ORIGIN/../lib")

# =========================================================================
# Source Files (the Makefile reads the set(..._SOURCES) lists from here)
# =========================================================================

set(COMMON_SOURCES
    src/common/pq_errors.c
    src/common/pq_utils.c
    src/common/pq_utils_extra.c
    src/common/pq_kem.c
    src/common/pq_sig.c
    src/common/hpke.c
    src/common/hybrid_kex.c
    src/common/crypto_registry.c
    src/common/crypto_builtins.c
    src/common/kem_mlkem.c
    src/common/kem_classical.c
    src/common/kem_hqc.c
    src/common/sig_providers.c
    src/common/hybrid_combiner.c
)

set(CORE_SOURCES
    src/core/server_config.c
    src/core/connection_manager.c
    src/core/tls_policy.c
    src/core/ocsp_staple.c
)

# Library modules the server does not use (event loop, drain, HTTP/1 parser,
# connection pool, HTTP/2 framing, HPACK; master_worker.c is #included by its
# test). They are built only into the unit tests, not into pq-tls-server.
set(LIBRARY_MODULE_SOURCES
    src/core/epoll_reactor.c
    src/core/graceful_drain.c
    src/http/http_parser.c
    src/http/conn_pool.c
    src/http/h2_frame.c
    src/http/hpack.c
)

set(PROXY_SOURCES
    src/proxy/http_proxy.c
    src/proxy/http_rewriter.c
)

set(MGMT_SOURCES
    src/mgmt/mgmt_server.c
    src/mgmt/mgmt_auth.c
    src/mgmt/mgmt_api.c
    src/mgmt/config_writer.c
    src/mgmt/json_helpers.c
    src/mgmt/cert_manager.c
    src/mgmt/log_streamer.c
    src/mgmt/static_assets.c
)

set(METRICS_SOURCES
    src/metrics/prometheus.c
)

set(SECURITY_SOURCES
    src/security/rate_limiter.c
    src/security/acl.c
    src/security/cidr.c
)

set(BENCHMARK_SOURCES
    src/benchmark/bench.c
    src/benchmark/bench_agility.c
)

set(SERVER_SOURCES
    src/server/main.c
)

# =========================================================================
# Build — Main Server
# =========================================================================

# PQ crypto library
add_library(pq_common STATIC ${COMMON_SOURCES})
target_include_directories(pq_common PUBLIC
    ${CMAKE_SOURCE_DIR}/src/common
    ${OQS_INCLUDE_DIR}
    ${OPENSSL_INCLUDE_DIR}
)
target_link_libraries(pq_common PUBLIC
    ${OQS_LIBRARY}
    OpenSSL::SSL
    OpenSSL::Crypto
    m
    dl
)

# Main server binary
add_executable(pq-tls-server
    ${SERVER_SOURCES}
    ${CORE_SOURCES}
    ${PROXY_SOURCES}
    ${MGMT_SOURCES}
    ${METRICS_SOURCES}
    ${SECURITY_SOURCES}
    ${BENCHMARK_SOURCES}
)

target_include_directories(pq-tls-server PRIVATE
    ${CMAKE_SOURCE_DIR}/src/common
    ${CMAKE_SOURCE_DIR}/src/core
    ${CMAKE_SOURCE_DIR}/src/http
    ${CMAKE_SOURCE_DIR}/src/proxy
    ${CMAKE_SOURCE_DIR}/src/mgmt
    ${CMAKE_SOURCE_DIR}/src/metrics
    ${CMAKE_SOURCE_DIR}/src/security
    ${CMAKE_SOURCE_DIR}/src/benchmark
    ${OQS_INCLUDE_DIR}
)

# Regenerate src/mgmt/static_assets.c (committed) from src/mgmt/static
add_custom_target(embed_assets
    COMMAND bash ${CMAKE_SOURCE_DIR}/tools/embed_assets.sh
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Embedding frontend static assets"
)

# Refuse to build a server whose embedded dashboard is stale: the check
# fails when src/mgmt/static_assets.c does not match src/mgmt/static.
file(GLOB_RECURSE MGMT_STATIC_FILES CONFIGURE_DEPENDS
     ${CMAKE_SOURCE_DIR}/src/mgmt/static/*)
add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/static_assets.checked
    COMMAND bash ${CMAKE_SOURCE_DIR}/tools/embed_assets.sh --check
    COMMAND ${CMAKE_COMMAND} -E touch ${CMAKE_BINARY_DIR}/static_assets.checked
    DEPENDS ${MGMT_STATIC_FILES}
            ${CMAKE_SOURCE_DIR}/src/mgmt/static_assets.c
            ${CMAKE_SOURCE_DIR}/tools/embed_assets.sh
    COMMENT "Checking src/mgmt/static_assets.c against src/mgmt/static"
)
add_custom_target(check_static_assets DEPENDS ${CMAKE_BINARY_DIR}/static_assets.checked)
add_dependencies(pq-tls-server check_static_assets)

target_link_libraries(pq-tls-server PRIVATE
    pq_common
    Threads::Threads
)

target_compile_definitions(pq-tls-server PRIVATE
    PQ_TLS_SERVER_VERSION="${PROJECT_VERSION}"
)

set_target_properties(pq-tls-server PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# =========================================================================
# Build — Test Suite
# =========================================================================

enable_testing()

set(TEST_SOURCES
    tests/test_main.c
    tests/test_http_parser.c
    tests/test_conn_pool.c
    tests/test_h2_frame.c
    tests/test_epoll_reactor.c
    tests/test_rate_limiter.c
    tests/test_acl.c
    tests/test_http_rewriter.c
    tests/test_tls_policy.c
    tests/test_hpack.c
    tests/test_graceful_drain.c
    tests/test_master_worker.c   # #includes src/core/master_worker.c itself
    tests/test_crypto_hpke.c      # links pq_common (see below)
    tests/test_crypto_providers.c # links pq_common (see below)
    tests/test_crypto_xcheck.c    # cross-checks against OpenSSL (>= 3.2 / 3.5)
    tests/test_server_config.c
    tests/test_ocsp_staple.c
    tests/test_mgmt_auth.c        # #includes src/mgmt/mgmt_auth.c and json_helpers.c
    tests/test_config_writer.c
    tests/test_cert_manager.c
)

# Server modules under test (plus LIBRARY_MODULE_SOURCES and pq_common)
set(TEST_MODULE_SOURCES
    src/core/tls_policy.c
    src/core/server_config.c
    src/core/ocsp_staple.c
    src/mgmt/config_writer.c
    src/mgmt/cert_manager.c
    src/proxy/http_rewriter.c
    src/security/rate_limiter.c
    src/security/acl.c
    src/security/cidr.c
)

add_executable(pq-tls-tests
    ${TEST_SOURCES}
    ${LIBRARY_MODULE_SOURCES}
    ${TEST_MODULE_SOURCES}
)

target_include_directories(pq-tls-tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src/common
    ${CMAKE_SOURCE_DIR}/src/core
    ${CMAKE_SOURCE_DIR}/src/http
    ${CMAKE_SOURCE_DIR}/src/proxy
    ${CMAKE_SOURCE_DIR}/src/metrics
    ${CMAKE_SOURCE_DIR}/src/security
    ${CMAKE_SOURCE_DIR}/src/benchmark
    ${OPENSSL_INCLUDE_DIR}
    ${OQS_INCLUDE_DIR}
)

target_link_libraries(pq-tls-tests PRIVATE
    pq_common            # crypto library under test (test_crypto_*.c)
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
)

set_target_properties(pq-tls-tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

add_test(NAME pq-tls-tests COMMAND pq-tls-tests)

# Crypto-agility registry tests (standalone runner with its own main)
add_executable(pq-tls-registry-tests tests/test_crypto_registry.c)
target_include_directories(pq-tls-registry-tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src/common
    ${OQS_INCLUDE_DIR}
)
target_link_libraries(pq-tls-registry-tests PRIVATE pq_common Threads::Threads)
set_target_properties(pq-tls-registry-tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
add_test(NAME pq-tls-registry-tests COMMAND pq-tls-registry-tests)

# Plugins for the loader tests (tests/plugins/test_plugin.c, one per variant)
set(PQ_TEST_PLUGIN_VARIANTS good noabi badabi noinit dup badcount nullfn nullmeta badname)
foreach(variant ${PQ_TEST_PLUGIN_VARIANTS})
    add_library(pqtest_plugin_${variant} MODULE tests/plugins/test_plugin.c)
    target_include_directories(pqtest_plugin_${variant} PRIVATE ${CMAKE_SOURCE_DIR}/src/common)
    target_compile_definitions(pqtest_plugin_${variant} PRIVATE PLUGIN_VARIANT_${variant})
    set_target_properties(pqtest_plugin_${variant} PROPERTIES
        PREFIX "" OUTPUT_NAME ${variant}
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test-plugins")
    add_dependencies(pq-tls-registry-tests pqtest_plugin_${variant})
endforeach()
target_compile_definitions(pq-tls-registry-tests PRIVATE
    PQ_TEST_PLUGIN_DIR="${CMAKE_BINARY_DIR}/test-plugins")

# Standalone registry benchmark runner (crypto-agility benchmarks, -p plugins)
add_executable(bench_runner
    src/benchmark/bench_runner.c
    src/benchmark/bench_agility.c
)
target_include_directories(bench_runner PRIVATE
    ${CMAKE_SOURCE_DIR}/src/common
    ${CMAKE_SOURCE_DIR}/src/benchmark
    ${OQS_INCLUDE_DIR}
)
target_link_libraries(bench_runner PRIVATE pq_common Threads::Threads)
set_target_properties(bench_runner PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# =========================================================================
# Install
# =========================================================================

# Components: runtime (server + bundled liboqs), devel (crypto library and
# headers), config (/etc/pq-tls-server/pq-tls-server.conf; overwritten by a
# plain `cmake --install`, scripts/install.sh keeps an existing one).
install(TARGETS pq-tls-server
    RUNTIME DESTINATION bin
    COMPONENT runtime
)

if(PQ_BUNDLE_LIBOQS)
    install(DIRECTORY ${OQS_LIBRARY_DIR}/
        DESTINATION lib
        COMPONENT runtime
        USE_SOURCE_PERMISSIONS
        FILES_MATCHING PATTERN "liboqs.so*"
        PATTERN "cmake" EXCLUDE
        PATTERN "pkgconfig" EXCLUDE
    )
endif()

install(TARGETS pq_common
    ARCHIVE DESTINATION lib
    COMPONENT devel
)

install(DIRECTORY src/common/
    DESTINATION include/pq-tls
    COMPONENT devel
    FILES_MATCHING PATTERN "*.h"
)

install(FILES etc/pq-tls-server.conf
    DESTINATION /etc/pq-tls-server
    COMPONENT config
)

# =========================================================================
# Summary
# =========================================================================

message(STATUS "")
message(STATUS "=== PQ-TLS Server v${PROJECT_VERSION} — Production Architecture ===")
message(STATUS "  OpenSSL:    ${OPENSSL_VERSION}")
message(STATUS "  liboqs:     ${OQS_LIBRARY}")
message(STATUS "  Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  Install:    ${CMAKE_INSTALL_PREFIX}")
message(STATUS "  Modules:    core proxy mgmt metrics security benchmark")
message(STATUS "  New:        crypto-agility registry plugin-loader hybrid-combiner")
message(STATUS "              bench-agility bench-runner")
message(STATUS "  Tests:      ctest (unit + registry), tests/e2e/*.sh (end-to-end)")
message(STATUS "")
