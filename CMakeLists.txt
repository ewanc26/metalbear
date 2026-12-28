cmake_minimum_required(VERSION 3.20)
project(
  metalbear
  VERSION 0.69.0
  DESCRIPTION "A C23-first AT Protocol Personal Data Server with isolated C++ modules"
  LANGUAGES C CXX)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wno-gcc-compat)

# Build provenance surfaced on the landing page and /_debug/health. Captured at
# configure time -- accurate for the common case (a fresh cmake + build, which
# is what both the Docker image and CI do); re-run cmake to refresh the commit
# after reconfiguring an existing build tree from a new commit without a full
# reconfigure in between.
#
# The Docker build's context deliberately excludes .git (see the repo root's
# .dockerignore -- keeping the context small), so git-detection can never see a
# commit from inside that build. Accept an external override instead: the
# Dockerfile passes -DMETALBEAR_BUILD_COMMIT=... from a build arg computed on
# the host, where .git *is* available. A CACHE variable set via -D on the
# initial configure wins over the set() below, so the override is used as-is and
# git-detection is skipped entirely; without an override this falls back to
# "unknown" outside a git checkout too (e.g. a source tarball).
set(METALBEAR_BUILD_COMMIT
    "unknown"
    CACHE
      STRING
      "Short git commit this build was compiled from; auto-detected unless overridden with -D."
)
if(METALBEAR_BUILD_COMMIT STREQUAL "unknown")
  find_package(Git QUIET)
  if(GIT_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
    execute_process(
      COMMAND ${GIT_EXECUTABLE} rev-parse --short=12 HEAD
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      OUTPUT_VARIABLE METALBEAR_BUILD_COMMIT
      OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(NOT METALBEAR_BUILD_COMMIT)
      set(METALBEAR_BUILD_COMMIT "unknown")
    endif()
  endif()
endif()
string(TIMESTAMP METALBEAR_BUILD_TIME "%Y-%m-%dT%H:%M:%SZ" UTC)

# Single source of truth for where this build sits on the software release
# life cycle (https://en.wikipedia.org/wiki/Software_release_life_cycle),
# surfaced alongside the other build provenance so an operator or a client
# doesn't have to infer it from the 0.x version number alone. One of
# "pre-alpha", "alpha", "beta", "rc", or "stable" by convention -- nothing
# enforces the value beyond that; see README.md's "Release stage" section.
# Override with -DMETALBEAR_RELEASE_STAGE=... per deployment; the default
# here is the project's own current stage, updated as it matures.
set(METALBEAR_RELEASE_STAGE
    "beta"
    CACHE
      STRING
      "Where this build sits on the software release life cycle (pre-alpha/alpha/beta/rc/stable)."
)

option(METALBEAR_BUILD_TESTS "Build MetalBear tests" ON)
find_package(SQLite3 REQUIRED)
# Some CMake/FindSQLite3 combinations (e.g. Debian bookworm's 3.25) populate
# SQLite3_LIBRARIES but do not define the SQLite3::SQLite3 imported target that
# later target_link_libraries calls rely on. Create it when absent so the build
# is portable across toolchains.
if(NOT TARGET SQLite3::SQLite3)
  add_library(SQLite3::SQLite3 UNKNOWN IMPORTED)
  set_target_properties(
    SQLite3::SQLite3
    PROPERTIES IMPORTED_LOCATION "${SQLite3_LIBRARY}"
               INTERFACE_INCLUDE_DIRECTORIES "${SQLite3_INCLUDE_DIR}")
endif()
find_package(Threads REQUIRED)
# The C++ dev tools link OpenSSL. Wolfram's subdirectory runs its own
# find_package(OpenSSL REQUIRED), but that only populates targets in wolfram's
# scope, so MetalBear must resolve OpenSSL::Crypto here.
find_package(OpenSSL REQUIRED)

# PCRE2 (8-bit/UTF-8 build) for explicit-slur record-key detection
# (src/repo/explicit_slurs.c) -- the reference's own detection patterns are
# Unicode character classes POSIX regex.h cannot express correctly. No
# standard CMake config package ships on every platform, so this goes
# through pkg-config (libpcre2-8.pc), which every target this project builds
# for already provides.
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8)

# Modular build profile (issue #32)
#
# MetalBear compiles the full server surface by default. An opt-in "minimal"
# profile targets constrained hosts (Raspberry Pi 1B/Zero): it turns every
# optional feature module OFF so each is omitted from compilation AND route
# registration, and its dependencies become unnecessary. Modules can also be
# toggled independently; the minimal profile is just a preset that disables
# them all. The normal (full) build is unchanged when no option is set.
set(METALBEAR_PROFILE
    "full"
    CACHE STRING "Build profile: 'full' (default) or 'minimal' (Pi 1B/Zero).")
set_property(CACHE METALBEAR_PROFILE PROPERTY STRINGS full minimal)

option(METALBEAR_MODULE_APPVIEW "Build AppView proxy routes" ON)
option(METALBEAR_MODULE_VIDEO "Build video upload routes" ON)
option(METALBEAR_MODULE_EMAIL "Build outbound email (SMTP) client and routes" ON)
option(METALBEAR_MODULE_DNS "Build dynamic DNS handle-publishing providers" ON)
option(METALBEAR_MODULE_WEBAUTHN "Build WebAuthn/passkey administration" ON)
option(METALBEAR_MODULE_SPACES "Build AT Protocol Spaces routes (experimental)"
       ON)
option(METALBEAR_MODULE_UPDATE_WATCHER
       "Build the self-update watcher and non-essential ops endpoints" ON)

# Optional at-rest encryption of the file-backed blob store payloads. When ON,
# the system libsodium library is required (no network FetchContent) and the
# blob store gains metalbear_blob_store_set_crypto_passphrase, which seals each
# stored blob's bytes with crypto_secretbox_easy (XSalsa20-Poly1305) using a
# key derived from the operator passphrase via crypto_pwhash (Argon2id). OFF by
# default so the default build stays dependency-free.
option(
  METALBEAR_BUILD_BLOB_CRYPTO
  "Encrypt file-backed blob store payloads at rest with libsodium" OFF)

if(METALBEAR_PROFILE STREQUAL "minimal")
  foreach(_mb_mod APPVIEW VIDEO EMAIL DNS WEBAUTHN UPDATE_WATCHER SPACES)
    set(METALBEAR_MODULE_${_mb_mod} OFF CACHE BOOL "" FORCE)
  endforeach()
endif()

# Wolfram is fetched pinned to a released tag by default, like the other
# wolfram consumers in this account (atperson, keepsake, bluesky-dadaist).
# The server target is what MetalBear links, so WOLFRAM_BUILD_SERVER stays ON;
# tests/examples and the C++ wrapper are unnecessary here.
#
# A dev build can opt into a live sibling checkout instead by setting
# METALBEAR_WOLFRAM_SOURCE_DIR (e.g. -DMETALBEAR_WOLFRAM_SOURCE_DIR=../wolfram).
# The pin is the expected path; the sibling is a development override.
set(METALBEAR_WOLFRAM_SOURCE_DIR "" CACHE PATH
    "Path to a wolfram checkout to build instead of the pinned release (dev only)")

set(WOLFRAM_BUILD_SERVER ON CACHE BOOL "" FORCE)
set(WOLFRAM_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(WOLFRAM_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(WOLFRAM_BUILD_CPP OFF CACHE BOOL "" FORCE)
# The Spaces module needs Wolfram's set hash and space URI code.
set(WOLFRAM_BUILD_SPACES ${METALBEAR_MODULE_SPACES} CACHE BOOL "" FORCE)

if(METALBEAR_WOLFRAM_SOURCE_DIR)
  if(NOT EXISTS "${METALBEAR_WOLFRAM_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
      "METALBEAR_WOLFRAM_SOURCE_DIR does not point to a wolfram checkout: "
      "'${METALBEAR_WOLFRAM_SOURCE_DIR}'")
  endif()
  message(STATUS "MetalBear: dev-mode wolfram checkout at ${METALBEAR_WOLFRAM_SOURCE_DIR}")
  set(METALBEAR_WOLFRAM_ROOT "${METALBEAR_WOLFRAM_SOURCE_DIR}")
  add_subdirectory("${METALBEAR_WOLFRAM_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/wolfram")
else()
  include(FetchContent)
  FetchContent_Declare(
    wolfram
    GIT_REPOSITORY https://github.com/ewanc26/wolfram.git
    GIT_TAG v0.59.0
    GIT_SHALLOW TRUE)
  FetchContent_MakeAvailable(wolfram)
  set(METALBEAR_WOLFRAM_ROOT "${wolfram_SOURCE_DIR}")
endif()
get_target_property(METALBEAR_CJSON_SOURCE_DIR cjson SOURCE_DIR)
target_compile_options(cjson PRIVATE -Wno-keyword-macro)

# Core sources always compiled regardless of module selection.
set(METALBEAR_CORE_SOURCES
  src/account/admission.c
  src/ops/metrics.c
  cpp/metalbear/account_registry.cpp
  src/account/account_context.c
  src/account/account_cache.c
  src/account/account_deletion.c
  src/account/deletion_sweep.c
  src/account/export_bundle.c
  src/storage/schema_version.c
  src/account/preferences_routes.c
  src/oauth/auth.c
  src/repo/backup.c
  src/repo/backup_schedule.c
  src/repo/repo_gc_schedule.c
  src/twofactor/totp.c
  src/twofactor/totp_routes.c
  src/repo/explicit_slurs.c
  src/repo/explicit_slurs_patterns.c
  src/handle/reserved.c
  src/handle/reserved_data.c
  src/oauth/oauth.c
  src/oauth/oauth_routes.c
  src/oauth/oauth_account_routes.c
  src/oauth/oauth_scope.c
  src/oauth/space_scope.c
  src/oauth/oauth_credentials.c
  cpp/metalbear/key_rotation.cpp
  src/repo/repo_store.c
  src/repo/repo_routes.c
  src/repo/did_document.c
  src/sequencer.c
  src/server.c
  src/server_drain.c
  src/server_auth.c
  src/server_guards.c
  src/notify.c
  src/server_identity.c
  src/admin/admin_routes.c
  src/admin/audit.c
  src/identity/identity_routes.c
  src/session/session_routes.c
  src/account/account_routes.c
  src/sync/sync_routes.c
  src/moderation/moderation_routes.c
  src/moderation/report.c
  src/repo/blob_store.c
  src/repo/blob_store_server.c
  src/repo/blob_lifecycle.c
  src/repo/blob_sweep.c
  src/ops/status.c
  src/ops/public_status.c
  src/branding.c
  src/ops/frontend_static.c
  src/webui/html.c
  src/label/label_store.c
  src/label/labels_routes.c
  src/ops/ops_routes.c
  src/lexicon_routes.c
  cpp/metalbear/config_file.cpp
  cpp/metalbear/log.cpp
  cpp/metalbear/account.cpp)

# Module-specific sources, appended only when the corresponding
# METALBEAR_MODULE_* option is ON.
if(METALBEAR_MODULE_DNS)
  list(APPEND METALBEAR_CORE_SOURCES
    src/dns/handle_dns.c src/dns/handle_dns_rfc2136.c)
endif()
if(METALBEAR_MODULE_UPDATE_WATCHER)
  list(APPEND METALBEAR_CORE_SOURCES src/ops/update_watcher.c)
endif()
if(METALBEAR_MODULE_VIDEO)
  list(APPEND METALBEAR_CORE_SOURCES
    src/video/video_routes.c cpp/metalbear/video_upload.cpp)
endif()
if(METALBEAR_MODULE_APPVIEW)
  list(APPEND METALBEAR_CORE_SOURCES src/appview/appview_routes.c
       src/appview/appview_proxy_http.c src/appview/appview_resolve.c
       src/appview/appview_raw.c)
endif()
if(METALBEAR_MODULE_WEBAUTHN)
  list(APPEND METALBEAR_CORE_SOURCES src/oauth/webauthn.c)
endif()
if(METALBEAR_MODULE_EMAIL)
  list(APPEND METALBEAR_CORE_SOURCES src/email.cpp)
endif()
if(METALBEAR_MODULE_SPACES)
  list(APPEND METALBEAR_CORE_SOURCES src/space/space_store.c
       src/space/space_routes.c)
endif()

add_library(metalbear_core ${METALBEAR_CORE_SOURCES})
target_include_directories(metalbear_core PUBLIC include
                           PUBLIC "${METALBEAR_CJSON_SOURCE_DIR}")
target_link_libraries(metalbear_core PUBLIC wolfram cjson
                      PRIVATE SQLite3::SQLite3 Threads::Threads PkgConfig::PCRE2 m)
# PUBLIC so consumers — and the test targets, which assert what the running
# server reports against what it was built as — see the version they link.
target_compile_definitions(
  metalbear_core
  PUBLIC METALBEAR_VERSION="${PROJECT_VERSION}"
  PUBLIC METALBEAR_BUILD_COMMIT="${METALBEAR_BUILD_COMMIT}"
  PUBLIC METALBEAR_BUILD_TIME="${METALBEAR_BUILD_TIME}"
  PUBLIC METALBEAR_RELEASE_STAGE="${METALBEAR_RELEASE_STAGE}"
  PUBLIC METALBEAR_SOURCE_WOLFRAM_LEXICON_DIR="${METALBEAR_WOLFRAM_ROOT}/lexicons")

# Propagate module enable/disable to the preprocessor so source files can
# #ifdef-guard module-specific includes, route registrations, and struct
# fields. PUBLIC so test targets inherit the same defines.
foreach(_mb_mod APPVIEW VIDEO EMAIL DNS WEBAUTHN UPDATE_WATCHER SPACES)
  if(METALBEAR_MODULE_${_mb_mod})
    target_compile_definitions(metalbear_core PUBLIC METALBEAR_MODULE_${_mb_mod})
  endif()
endforeach()

# At-rest blob-store encryption (METALBEAR_BUILD_BLOB_CRYPTO). libsodium must be
# installed on the system; there is no network FetchContent. The compile
# definition is PUBLIC so consumers and test targets that call
# metalbear_blob_store_set_crypto_passphrase also see METALBEAR_BUILD_BLOB_CRYPTO.
if(METALBEAR_BUILD_BLOB_CRYPTO)
  find_package(sodium QUIET)
  if(NOT sodium_FOUND)
    find_path(SODIUM_INCLUDE_DIR NAMES sodium.h)
    find_library(SODIUM_LIBRARY NAMES sodium)
    if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
      set(sodium_FOUND TRUE)
      set(sodium_INCLUDE_DIRS ${SODIUM_INCLUDE_DIR})
      set(sodium_LIBRARIES ${SODIUM_LIBRARY})
    endif()
  endif()
  if(NOT sodium_FOUND)
    message(
      FATAL_ERROR
        "METALBEAR_BUILD_BLOB_CRYPTO=ON but libsodium was not found on this "
        "system. Install it (e.g. `brew install libsodium` / `apt install "
        "libsodium-dev`) or build with METALBEAR_BUILD_BLOB_CRYPTO=OFF.")
  endif()
  target_include_directories(metalbear_core PRIVATE ${sodium_INCLUDE_DIRS})
  target_link_libraries(metalbear_core PRIVATE ${sodium_LIBRARIES})
  target_compile_definitions(metalbear_core PUBLIC METALBEAR_BUILD_BLOB_CRYPTO)
  message(
    STATUS
      "libsodium found (${sodium_LIBRARIES}) — encrypting file-backed blob store payloads at rest"
  )
endif()

# nftw() and its FTW_* flags are XSI extensions. Wolfram exports
# _POSIX_C_SOURCE/_DEFAULT_SOURCE, which is enough for strdup and friends but
# does not set __USE_XOPEN_EXTENDED, so glibc still hides FTW_DEPTH/FTW_PHYS.
# PUBLIC so the test targets, which recursively delete their fixture trees,
# inherit it too — the Docker image builds with tests off and so never caught
# this, while CI did.
if(UNIX)
  target_compile_definitions(metalbear_core PUBLIC _XOPEN_SOURCE=700)
  if(APPLE)
    target_compile_definitions(metalbear_core PUBLIC _DARWIN_C_SOURCE)
  endif()
endif()
target_compile_options(metalbear_core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(metalbear src/main.c)
target_link_libraries(metalbear PRIVATE metalbear_core)
if(UNIX AND NOT APPLE)
  # metalbear_core links C++ translation units (account.cpp and friends), so
  # this binary depends on libstdc++/libgcc_s even though main.c is C. Both the
  # Alpine and Debian runtime images copy only this one file and never install
  # those packages — matching the Dockerfiles' documented "single self-contained
  # binary" design — so on a musl runtime the dynamic linker fails outright
  # (libstdc++.so.6: No such file or directory) and on glibc it depends on some
  # other package having pulled libstdc++ in as a side effect. Link both
  # statically so the binary never depends on either being present.
  target_link_options(metalbear PRIVATE -static-libgcc -static-libstdc++)
endif()

if(METALBEAR_BUILD_TESTS)
  enable_testing()
  add_executable(test_metalbear test/test_server.c)
  target_link_libraries(test_metalbear PRIVATE metalbear_core)
  target_include_directories(test_metalbear
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_server COMMAND test_metalbear)

  add_executable(test_metalbear_public_status test/test_public_status.c)
  target_link_libraries(test_metalbear_public_status PRIVATE metalbear_core)
  target_include_directories(test_metalbear_public_status
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_public_status COMMAND test_metalbear_public_status)

  add_executable(test_metalbear_lexicon_resolve test/test_lexicon_resolve.c)
  target_link_libraries(test_metalbear_lexicon_resolve PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_lexicon_resolve PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                           "${METALBEAR_WOLFRAM_ROOT}/test")
  target_compile_definitions(
    test_metalbear_lexicon_resolve
    PRIVATE METALBEAR_TEST_LEXICON_DIR="${METALBEAR_WOLFRAM_ROOT}/lexicons")
  add_test(NAME metalbear_lexicon_resolve
           COMMAND test_metalbear_lexicon_resolve)

  add_executable(test_metalbear_mod_service test/test_mod_service.c)
  target_link_libraries(test_metalbear_mod_service PRIVATE metalbear_core)
  target_include_directories(test_metalbear_mod_service
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_mod_service COMMAND test_metalbear_mod_service)

  add_executable(test_metalbear_admin_search test/test_admin_search.c)
  target_link_libraries(test_metalbear_admin_search PRIVATE metalbear_core)
  target_include_directories(test_metalbear_admin_search
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_admin_search COMMAND test_metalbear_admin_search)

  add_executable(test_metalbear_admin_audit test/test_admin_audit.c)
  target_link_libraries(test_metalbear_admin_audit
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_admin_audit
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                     "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_admin_audit COMMAND test_metalbear_admin_audit)

  add_executable(test_metalbear_auth test/test_auth.c)
  target_link_libraries(test_metalbear_auth PRIVATE metalbear_core)
  add_test(NAME metalbear_auth COMMAND test_metalbear_auth)

  add_executable(test_metalbear_auth_unknown_subject
                 test/test_auth_unknown_subject.c)
  target_link_libraries(test_metalbear_auth_unknown_subject
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_auth_unknown_subject
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_auth_unknown_subject
           COMMAND test_metalbear_auth_unknown_subject)

  add_executable(test_metalbear_oauth test/test_oauth.c)
  target_link_libraries(test_metalbear_oauth PRIVATE metalbear_core)
  add_test(NAME metalbear_oauth COMMAND test_metalbear_oauth)

  add_executable(test_metalbear_oauth_metadata test/test_oauth_metadata.c)
  target_link_libraries(test_metalbear_oauth_metadata PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_oauth_metadata PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                          "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_oauth_metadata COMMAND test_metalbear_oauth_metadata)

  # private_key_jwt client auth at the token endpoint: serves the client's
  # metadata + jwks from a local MHD stub and drives /oauth/token over the wire,
  # covering the happy path and every client-auth failure.
  add_executable(test_metalbear_oauth_token_assertion
                 test/test_oauth_token_assertion.c)
  target_link_libraries(
    test_metalbear_oauth_token_assertion
    PRIVATE metalbear_core ${MICROHTTPD_LIBRARY} Threads::Threads
            OpenSSL::Crypto)
  target_include_directories(
    test_metalbear_oauth_token_assertion
    PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}" "${METALBEAR_WOLFRAM_ROOT}/test"
            ${MICROHTTPD_INCLUDE_DIR})
  add_test(NAME metalbear_oauth_token_assertion
           COMMAND test_metalbear_oauth_token_assertion)

  add_executable(test_metalbear_oauth_scope test/test_oauth_scope.c)
  target_link_libraries(test_metalbear_oauth_scope PRIVATE metalbear_core)
  target_include_directories(test_metalbear_oauth_scope
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_oauth_scope COMMAND test_metalbear_oauth_scope)

  add_executable(test_metalbear_routes test/test_routes.c)
  target_link_libraries(test_metalbear_routes PRIVATE metalbear_core)
  target_include_directories(test_metalbear_routes
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_routes COMMAND test_metalbear_routes)

  add_executable(test_metalbear_webui_html test/test_webui_html.c)
  target_link_libraries(test_metalbear_webui_html PRIVATE metalbear_core)
  target_include_directories(test_metalbear_webui_html
                             PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
  add_test(NAME metalbear_webui_html COMMAND test_metalbear_webui_html)

  add_executable(test_metalbear_frontend_static test/test_frontend_static.c)
  target_link_libraries(test_metalbear_frontend_static PRIVATE metalbear_core)
  target_include_directories(test_metalbear_frontend_static
                             PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
  add_test(NAME metalbear_frontend_static
           COMMAND test_metalbear_frontend_static)

  add_executable(test_metalbear_label_store test/test_label_store.c)
  target_link_libraries(test_metalbear_label_store PRIVATE metalbear_core)
  target_include_directories(test_metalbear_label_store
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_label_store COMMAND test_metalbear_label_store)

  add_executable(test_metalbear_registry test/test_registry.c)
  target_link_libraries(test_metalbear_registry PRIVATE metalbear_core)
  add_test(NAME metalbear_registry COMMAND test_metalbear_registry)

  if(METALBEAR_MODULE_VIDEO)
    add_executable(test_metalbear_video_upload test/test_video_upload.cpp)
    target_link_libraries(test_metalbear_video_upload PRIVATE metalbear_core
                                                              SQLite3::SQLite3)
    target_include_directories(test_metalbear_video_upload
                               PRIVATE "${METALBEAR_WOLFRAM_ROOT}/test")
    add_test(NAME metalbear_video_upload COMMAND test_metalbear_video_upload)
  endif()

  add_executable(test_metalbear_account_cache test/test_account_cache.c)
  target_link_libraries(test_metalbear_account_cache PRIVATE metalbear_core)
  add_test(NAME metalbear_account_cache COMMAND test_metalbear_account_cache)

  add_executable(test_metalbear_config_file test/test_config_file.c)
  target_link_libraries(test_metalbear_config_file PRIVATE metalbear_core)
  target_include_directories(test_metalbear_config_file
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  # Run from the source tree so the shipped config.example.toml is reachable.
  add_test(NAME metalbear_config_file COMMAND test_metalbear_config_file
           WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

  add_executable(test_metalbear_config_file_yaml test/test_config_file_yaml.c)
  target_link_libraries(test_metalbear_config_file_yaml PRIVATE metalbear_core)
  target_include_directories(test_metalbear_config_file_yaml
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  # Run from the source tree so the shipped config.example.yaml is reachable.
  add_test(NAME metalbear_config_file_yaml
          COMMAND test_metalbear_config_file_yaml
          WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

  # DNS publisher tests need the DNS module (off in the minimal profile).
  if(METALBEAR_MODULE_DNS)
    # Runs the publisher against a stand-in for the Cloudflare API, so the
    # requests it would send to a live zone can be asserted on directly.
    find_path(MICROHTTPD_INCLUDE_DIR NAMES microhttpd.h REQUIRED)
    find_library(MICROHTTPD_LIBRARY NAMES microhttpd REQUIRED)
    add_executable(test_metalbear_handle_dns test/test_handle_dns.c)
    target_link_libraries(
      test_metalbear_handle_dns PRIVATE metalbear_core ${MICROHTTPD_LIBRARY}
                                        Threads::Threads)
    target_include_directories(
      test_metalbear_handle_dns PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                        ${MICROHTTPD_INCLUDE_DIR})
    add_test(NAME metalbear_handle_dns COMMAND test_metalbear_handle_dns)

    add_executable(test_metalbear_handle_dns_rfc2136
                   test/test_handle_dns_rfc2136.c)
    target_link_libraries(test_metalbear_handle_dns_rfc2136
                          PRIVATE metalbear_core Threads::Threads)
    target_include_directories(test_metalbear_handle_dns_rfc2136
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_handle_dns_rfc2136
             COMMAND test_metalbear_handle_dns_rfc2136)
  endif()

  if(METALBEAR_MODULE_EMAIL)
    add_executable(test_metalbear_backup test/test_backup.c)
    target_link_libraries(test_metalbear_backup PRIVATE metalbear_core
                                                        SQLite3::SQLite3)
    target_include_directories(test_metalbear_backup
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_backup COMMAND test_metalbear_backup)
  endif()

  add_executable(test_metalbear_backup_schedule test/test_backup_schedule.c)
  target_link_libraries(test_metalbear_backup_schedule PRIVATE metalbear_core
                                                               SQLite3::SQLite3)
  target_include_directories(test_metalbear_backup_schedule
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_backup_schedule COMMAND test_metalbear_backup_schedule)

  add_executable(test_metalbear_branding test/test_branding.c)
  target_link_libraries(test_metalbear_branding PRIVATE metalbear_core)
  add_test(NAME metalbear_branding COMMAND test_metalbear_branding)

  add_executable(test_metalbear_twofactor_totp test/test_twofactor_totp.c)
  target_link_libraries(test_metalbear_twofactor_totp PRIVATE metalbear_core)
  target_include_directories(test_metalbear_twofactor_totp
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_twofactor_totp COMMAND test_metalbear_twofactor_totp)

  add_executable(test_metalbear_totp_login test/test_totp_login.c)
  target_link_libraries(test_metalbear_totp_login PRIVATE metalbear_core)
  target_include_directories(test_metalbear_totp_login
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_totp_login COMMAND test_metalbear_totp_login)

  add_executable(test_metalbear_multi_account test/test_multi_account.c)
  target_link_libraries(test_metalbear_multi_account PRIVATE metalbear_core
                                                             SQLite3::SQLite3)
  target_include_directories(test_metalbear_multi_account
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_multi_account COMMAND test_metalbear_multi_account)

  add_executable(test_metalbear_single_user test/test_single_user.c)
  target_link_libraries(test_metalbear_single_user PRIVATE metalbear_core
                                                           SQLite3::SQLite3)
  target_include_directories(test_metalbear_single_user
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_single_user COMMAND test_metalbear_single_user)

  add_executable(test_metalbear_takedown test/test_takedown.c)
  target_link_libraries(test_metalbear_takedown PRIVATE metalbear_core
                                                        SQLite3::SQLite3)
  target_include_directories(test_metalbear_takedown
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_takedown COMMAND test_metalbear_takedown)

  # Parity-audit fixes: createReport union $type + params lifetime, createAccount
  # validation, sync/session/repo write semantics, and local getProfile.
  add_executable(test_metalbear_audit_moderation test/test_audit_moderation.c)
  target_link_libraries(test_metalbear_audit_moderation
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_audit_moderation
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_audit_moderation
           COMMAND test_metalbear_audit_moderation)

  add_executable(test_metalbear_admission test/test_admission.c)
  target_link_libraries(test_metalbear_admission PRIVATE metalbear_core)
  add_test(NAME metalbear_admission COMMAND test_metalbear_admission)

  add_executable(test_metalbear_drain test/test_drain.c)
  target_link_libraries(test_metalbear_drain PRIVATE metalbear_core)
  add_test(NAME metalbear_drain COMMAND test_metalbear_drain)

  add_executable(test_metalbear_audit_account test/test_audit_account.c)
  target_link_libraries(test_metalbear_audit_account
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_audit_account
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_audit_account COMMAND test_metalbear_audit_account)

  add_executable(test_metalbear_audit_sync test/test_audit_sync.c)
  target_link_libraries(test_metalbear_audit_sync
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_audit_sync
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_audit_sync COMMAND test_metalbear_audit_sync)

  if(METALBEAR_MODULE_APPVIEW)
    add_executable(test_metalbear_audit_identity test/test_audit_identity.c)
    target_link_libraries(test_metalbear_audit_identity
                          PRIVATE metalbear_core SQLite3::SQLite3)
    target_include_directories(test_metalbear_audit_identity
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_audit_identity COMMAND test_metalbear_audit_identity)
  endif()

  add_executable(test_metalbear_rate_limits test/test_rate_limits.c)
  target_link_libraries(test_metalbear_rate_limits PRIVATE metalbear_core
                                                           SQLite3::SQLite3)
  target_include_directories(test_metalbear_rate_limits
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_rate_limits COMMAND test_metalbear_rate_limits)

  add_executable(test_metalbear_trusted_client_ip test/test_trusted_client_ip.c)
  target_link_libraries(test_metalbear_trusted_client_ip
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_trusted_client_ip
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_trusted_client_ip
           COMMAND test_metalbear_trusted_client_ip)

  add_executable(test_metalbear_account_email_tokens
                 test/test_account_email_tokens.c)
  target_link_libraries(test_metalbear_account_email_tokens
                        PRIVATE metalbear_core SQLite3::SQLite3)
  target_include_directories(test_metalbear_account_email_tokens
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_account_email_tokens
          COMMAND test_metalbear_account_email_tokens)

  if(METALBEAR_MODULE_EMAIL)
    add_executable(test_metalbear_email_internal test/test_email_internal.c)
    target_link_libraries(test_metalbear_email_internal PRIVATE metalbear_core)
    add_test(NAME metalbear_email_internal COMMAND test_metalbear_email_internal)
  endif()

  add_executable(test_metalbear_notify_channels test/test_notify_channels.c)
  target_link_libraries(test_metalbear_notify_channels PRIVATE metalbear_core
                                                              Threads::Threads)
  add_test(NAME metalbear_notify_channels COMMAND test_metalbear_notify_channels)

  if(METALBEAR_MODULE_EMAIL)
    add_executable(test_metalbear_account_email_send_failure
                   test/test_account_email_send_failure.c)
    target_link_libraries(test_metalbear_account_email_send_failure
                          PRIVATE metalbear_core)
    target_include_directories(test_metalbear_account_email_send_failure
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_account_email_send_failure
            COMMAND test_metalbear_account_email_send_failure)
  endif()

  if(METALBEAR_MODULE_APPVIEW)
    add_executable(test_metalbear_proxy test/test_proxy.c)
    target_link_libraries(test_metalbear_proxy PRIVATE metalbear_core
                                                       Threads::Threads)
    target_include_directories(test_metalbear_proxy
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_proxy COMMAND test_metalbear_proxy)
  endif()

  if(METALBEAR_MODULE_APPVIEW)
    add_executable(test_metalbear_proxy_refusal test/test_proxy_refusal.c)
    target_link_libraries(test_metalbear_proxy_refusal
                          PRIVATE metalbear_core Threads::Threads)
    target_include_directories(test_metalbear_proxy_refusal
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_proxy_refusal COMMAND test_metalbear_proxy_refusal)

    add_executable(test_metalbear_appview_reads test/test_appview_reads.c)
    target_link_libraries(test_metalbear_appview_reads
                          PRIVATE metalbear_core Threads::Threads)
    target_include_directories(test_metalbear_appview_reads
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_appview_reads COMMAND test_metalbear_appview_reads)

    add_executable(test_metalbear_oauth_permissions
                   test/test_oauth_permissions.c)
    target_link_libraries(test_metalbear_oauth_permissions
                          PRIVATE metalbear_core)
    target_include_directories(test_metalbear_oauth_permissions
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_oauth_permissions
             COMMAND test_metalbear_oauth_permissions)
  endif()

  add_executable(test_metalbear_crawl_log test/test_crawl_log.c)
  target_link_libraries(test_metalbear_crawl_log PRIVATE metalbear_core
                                                         Threads::Threads)
  target_include_directories(
    test_metalbear_crawl_log PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                     "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                     "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_crawl_log COMMAND test_metalbear_crawl_log)

  if(METALBEAR_MODULE_SPACES)
    add_executable(test_metalbear_spaces test/test_spaces.c)
    target_link_libraries(test_metalbear_spaces
                          PRIVATE metalbear_core SQLite::SQLite3)
    target_include_directories(test_metalbear_spaces
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_spaces COMMAND test_metalbear_spaces)

    add_executable(test_metalbear_space_scope test/test_space_scope.c)
    target_link_libraries(test_metalbear_space_scope PRIVATE metalbear_core)
    add_test(NAME metalbear_space_scope COMMAND test_metalbear_space_scope)
  endif()

  if(METALBEAR_MODULE_APPVIEW)
    add_executable(test_metalbear_appview_route_classification
                   test/test_appview_route_classification.c)
    target_link_libraries(test_metalbear_appview_route_classification
                          PRIVATE metalbear_core Threads::Threads)
    target_include_directories(test_metalbear_appview_route_classification
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_appview_route_classification
            COMMAND test_metalbear_appview_route_classification)
  endif()

  add_executable(test_metalbear_oauth_device_session
                 test/test_oauth_device_session.c)
  target_link_libraries(test_metalbear_oauth_device_session
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_oauth_device_session
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_oauth_device_session
           COMMAND test_metalbear_oauth_device_session)

  if(METALBEAR_MODULE_WEBAUTHN)
    add_executable(test_metalbear_oauth_passkey test/test_oauth_passkey.c)
    target_link_libraries(test_metalbear_oauth_passkey
                          PRIVATE metalbear_core OpenSSL::Crypto)
    target_include_directories(test_metalbear_oauth_passkey
                               PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
    add_test(NAME metalbear_oauth_passkey COMMAND test_metalbear_oauth_passkey)
  endif()

  add_executable(test_metalbear_oauth_multi_device_session
                 test/test_oauth_multi_device_session.c)
  target_link_libraries(test_metalbear_oauth_multi_device_session
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_oauth_multi_device_session
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_oauth_multi_device_session
           COMMAND test_metalbear_oauth_multi_device_session)

  add_executable(test_metalbear_oauth_account_routes
                 test/test_oauth_account_routes.c)
  target_link_libraries(test_metalbear_oauth_account_routes
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_oauth_account_routes
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_oauth_account_routes
           COMMAND test_metalbear_oauth_account_routes)

  add_executable(test_metalbear_oauth_authorize_info
                 test/test_oauth_authorize_info.c)
  target_link_libraries(test_metalbear_oauth_authorize_info
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_oauth_authorize_info
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_oauth_authorize_info
           COMMAND test_metalbear_oauth_authorize_info)

  add_executable(test_metalbear_repo_store test/test_repo_store.c)
  target_link_libraries(test_metalbear_repo_store PRIVATE metalbear_core
                                                          SQLite::SQLite3)
  target_include_directories(
    test_metalbear_repo_store PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                      "${METALBEAR_WOLFRAM_ROOT}/test")
  target_compile_definitions(
    test_metalbear_repo_store
    PRIVATE METALBEAR_TEST_LEXICON_DIR="${METALBEAR_WOLFRAM_ROOT}/lexicons")
  add_test(NAME metalbear_repo_store COMMAND test_metalbear_repo_store)

  add_executable(test_metalbear_repo_read_after_write
                 test/test_repo_read_after_write.c)
  target_link_libraries(test_metalbear_repo_read_after_write
                        PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_repo_read_after_write PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                                 "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_repo_read_after_write
           COMMAND test_metalbear_repo_read_after_write)

  add_executable(test_metalbear_account_quotas test/test_account_quotas.c)
  target_link_libraries(test_metalbear_account_quotas PRIVATE metalbear_core
                        SQLite::SQLite3)
  target_include_directories(
    test_metalbear_account_quotas PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                        "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_account_quotas COMMAND test_metalbear_account_quotas)

  add_executable(test_metalbear_repo_store_resolver
                 test/test_repo_store_resolver.c)
  target_link_libraries(test_metalbear_repo_store_resolver
                        PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_repo_store_resolver PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
"${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_repo_store_resolver
           COMMAND test_metalbear_repo_store_resolver)

  add_executable(test_metalbear_blob_store test/test_blob_store.c)
  target_link_libraries(test_metalbear_blob_store
                        PRIVATE metalbear_core Threads::Threads)
  target_include_directories(test_metalbear_blob_store
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_blob_store COMMAND test_metalbear_blob_store)

  add_executable(test_metalbear_blob_gc test/test_blob_gc.c)
  target_link_libraries(test_metalbear_blob_gc PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_blob_gc PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                   "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_blob_gc COMMAND test_metalbear_blob_gc)

  add_executable(test_metalbear_blob_lifecycle test/test_blob_lifecycle.c)
  target_link_libraries(test_metalbear_blob_lifecycle PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_blob_lifecycle PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                          "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_blob_lifecycle COMMAND test_metalbear_blob_lifecycle)

  add_executable(test_metalbear_repo_gc test/test_repo_gc.c)
  target_link_libraries(test_metalbear_repo_gc PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_repo_gc PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                   "${METALBEAR_WOLFRAM_ROOT}/test"
                                   "${CMAKE_CURRENT_SOURCE_DIR}/src/repo")
  add_test(NAME metalbear_repo_gc COMMAND test_metalbear_repo_gc)

  add_executable(test_metalbear_import_repo test/test_import_repo.c)
  target_link_libraries(test_metalbear_import_repo PRIVATE metalbear_core)
  target_include_directories(test_metalbear_import_repo
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_import_repo COMMAND test_metalbear_import_repo)

  add_executable(test_metalbear_identity_plc_operation
                 test/test_identity_plc_operation.c)
  target_link_libraries(test_metalbear_identity_plc_operation
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_identity_plc_operation
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_identity_plc_operation
          COMMAND test_metalbear_identity_plc_operation)

  add_executable(test_metalbear_handle_plc_update
                 test/test_handle_plc_update.c)
  target_link_libraries(test_metalbear_handle_plc_update
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_handle_plc_update
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_handle_plc_update
          COMMAND test_metalbear_handle_plc_update)

  add_executable(test_metalbear_custom_domain_handles
                 test/test_custom_domain_handles.c)
  target_link_libraries(test_metalbear_custom_domain_handles
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_custom_domain_handles
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_custom_domain_handles
          COMMAND test_metalbear_custom_domain_handles)

  add_executable(test_metalbear_admin_signing_key
                 test/test_admin_signing_key.c)
  target_link_libraries(test_metalbear_admin_signing_key
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_admin_signing_key
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_admin_signing_key
          COMMAND test_metalbear_admin_signing_key)

  add_executable(test_metalbear_well_known_did_port
                 test/test_well_known_did_port.c)
  target_link_libraries(test_metalbear_well_known_did_port
                        PRIVATE metalbear_core)
  target_include_directories(test_metalbear_well_known_did_port
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_well_known_did_port
          COMMAND test_metalbear_well_known_did_port)

  add_executable(test_metalbear_explicit_slurs test/test_explicit_slurs.c)
  target_link_libraries(test_metalbear_explicit_slurs PRIVATE metalbear_core)
  target_include_directories(test_metalbear_explicit_slurs
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_explicit_slurs
          COMMAND test_metalbear_explicit_slurs)

  add_executable(test_metalbear_reserved_handles
                 test/test_reserved_handles.c)
  target_link_libraries(test_metalbear_reserved_handles PRIVATE metalbear_core)
  target_include_directories(test_metalbear_reserved_handles
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_reserved_handles
           COMMAND test_metalbear_reserved_handles)

  add_executable(test_metalbear_handle_availability
                 test/test_handle_availability.c)
  target_link_libraries(test_metalbear_handle_availability
                        PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_handle_availability PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                               "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_handle_availability
           COMMAND test_metalbear_handle_availability)

  add_executable(test_metalbear_deletion_sweep test/test_deletion_sweep.c)
  target_link_libraries(test_metalbear_deletion_sweep PRIVATE metalbear_core
                                                      SQLite3::SQLite3)
  target_include_directories(
    test_metalbear_deletion_sweep PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}"
                                          "${METALBEAR_WOLFRAM_ROOT}/test")
  add_test(NAME metalbear_deletion_sweep COMMAND test_metalbear_deletion_sweep)

  add_executable(test_metalbear_export_bundle test/test_export_bundle.c)
  target_link_libraries(test_metalbear_export_bundle PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_export_bundle
    PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_export_bundle COMMAND test_metalbear_export_bundle)

  add_executable(test_metalbear_conformance test/test_conformance.c)
  target_link_libraries(test_metalbear_conformance PRIVATE metalbear_core)
  target_include_directories(
    test_metalbear_conformance PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_conformance COMMAND test_metalbear_conformance)
  # Same protocol checks against a locally started single-user host (issue
  # #264). The one account the checker creates is the bootstrap account.
  add_test(NAME metalbear_conformance_single_user
           COMMAND test_metalbear_conformance)
  set_tests_properties(metalbear_conformance_single_user
                       PROPERTIES ENVIRONMENT
                                  "METALBEAR_CONFORMANCE_SINGLE_USER=1")

  add_executable(test_metalbear_schema_version test/test_schema_version.c)
  target_link_libraries(test_metalbear_schema_version
                        PRIVATE metalbear_core SQLite3::SQLite3)
  add_test(NAME metalbear_schema_version COMMAND test_metalbear_schema_version)

  add_executable(test_metalbear_metrics test/test_metrics.c)
  target_link_libraries(test_metalbear_metrics PRIVATE metalbear_core)
  target_include_directories(test_metalbear_metrics
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_metrics COMMAND test_metalbear_metrics)

  add_executable(test_metalbear_repo_parallel test/test_repo_parallel.c)
  target_link_libraries(test_metalbear_repo_parallel
                        PRIVATE metalbear_core Threads::Threads)
  target_include_directories(test_metalbear_repo_parallel
                            PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  add_test(NAME metalbear_repo_parallel
           COMMAND test_metalbear_repo_parallel)
endif()

# C++ dev tools (replacements for the Python tools of the same name). Guarded so
# the build still works while the sources are mid-migration and may be
# incomplete.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/firehose_probe.cpp")
  add_executable(firehose_probe tools/firehose_probe.cpp)
  target_link_libraries(firehose_probe PRIVATE OpenSSL::Crypto OpenSSL::SSL)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/verify_repo_car.cpp")
  find_package(CURL REQUIRED)
  add_executable(verify_repo_car tools/verify_repo_car.cpp)
  target_link_libraries(verify_repo_car PRIVATE OpenSSL::Crypto CURL::libcurl)
endif()

# pdsadmin/metalbear-admin.sh against a stub curl.
if(METALBEAR_BUILD_TESTS)
  add_test(NAME metalbear_admin_cli
           COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test/pdsadmin/test_admin.sh")
  set_tests_properties(metalbear_admin_cli PROPERTIES SKIP_RETURN_CODE 77)
endif()

# Offline maintenance helper used by pdsadmin against a stopped data dir.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/metalbear_maint.c")
  add_executable(metalbear-maint tools/metalbear_maint.c)
  target_link_libraries(metalbear-maint PRIVATE metalbear_core)
  target_include_directories(metalbear-maint
                             PRIVATE "${METALBEAR_CJSON_SOURCE_DIR}")
  if(METALBEAR_BUILD_TESTS AND EXISTS
     "${CMAKE_CURRENT_SOURCE_DIR}/test/pdsadmin/test_maintenance.sh")
    add_test(
      NAME metalbear_maintenance_commands
      COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test/pdsadmin/test_maintenance.sh")
    set_tests_properties(
      metalbear_maintenance_commands
      PROPERTIES ENVIRONMENT "METALBEAR_MAINT_BIN=$<TARGET_FILE:metalbear-maint>")
  endif()
endif()
