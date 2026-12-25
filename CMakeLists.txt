# Copyright 2026 DataToGo Limited
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.26)

set(TARGET_NAME keyshred)

set(EXTENSION_NAME ${TARGET_NAME}_extension)
set(LOADABLE_EXTENSION_NAME ${TARGET_NAME}_loadable_extension)

project(${TARGET_NAME})

set(CMAKE_CXX_STANDARD
    "17"
    CACHE STRING "C++ standard to enforce")
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---------------------------------------------------------------------------
# The Rust library (keyshred-ffi from the main KeyShred repository). All
# cryptography, key-store access, KMS calls, forget, holds and audit live there;
# this extension only calls its C interface.
#
# KEYSHRED_SOURCE_DIR points at a checkout of
# https://github.com/keyshred-io/keyshred. Default: the pinned submodule in
# third_party/keyshred. Override with -DKEYSHRED_SOURCE_DIR=... or the
# KEYSHRED_SOURCE_DIR environment variable.
# ---------------------------------------------------------------------------
set(KEYSHRED_SOURCE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/keyshred"
    CACHE PATH "Checkout of the main KeyShred repository")
if(DEFINED ENV{KEYSHRED_SOURCE_DIR})
  set(KEYSHRED_SOURCE_DIR
      "$ENV{KEYSHRED_SOURCE_DIR}"
      CACHE PATH "Checkout of the main KeyShred repository" FORCE)
endif()
# Cloud backends compiled into the extension (comma-separated Cargo features of
# keyshred-ffi: aws, gcp, azure). Empty: local folder and dev KMS only.
set(KEYSHRED_FFI_FEATURES
    "aws"
    CACHE STRING "Cargo features of keyshred-ffi")

if(NOT EXISTS "${KEYSHRED_SOURCE_DIR}/crates/keyshred-ffi/Cargo.toml")
  message(
    FATAL_ERROR
      "KeyShred sources not found in ${KEYSHRED_SOURCE_DIR}. Run "
      "'git submodule update --init --recursive' or set KEYSHRED_SOURCE_DIR.")
endif()

include(FetchContent)
FetchContent_Declare(
  Corrosion
  GIT_REPOSITORY https://github.com/corrosion-rs/corrosion.git
  GIT_TAG 1499b14e4906a2890f5cee1547c8848db261753d # v0.6.1
)
FetchContent_MakeAvailable(Corrosion)

string(REPLACE "," ";" KEYSHRED_FFI_FEATURE_LIST "${KEYSHRED_FFI_FEATURES}")
corrosion_import_crate(
  MANIFEST_PATH
  "${KEYSHRED_SOURCE_DIR}/Cargo.toml"
  CRATES
  keyshred-ffi
  CRATE_TYPES
  staticlib
  LOCKED
  FEATURES
  ${KEYSHRED_FFI_FEATURE_LIST})

# DuckDB links the static C runtime on Windows (/MT). Build the Rust crates, and
# the C code their build scripts compile (aws-lc), against it too: RUSTFLAGS
# reach the build scripts, so the cc crate picks /MT.
if(MSVC)
  corrosion_add_target_rustflags(keyshred "-Ctarget-feature=+crt-static")
endif()

# Put the Rust library in its own folder: on Windows it is keyshred.lib, the
# same name as the loadable extension's import library.
set_target_properties(keyshred PROPERTIES ARCHIVE_OUTPUT_DIRECTORY
                                          "${CMAKE_CURRENT_BINARY_DIR}/rust")

# System libraries the Rust crates need beyond Corrosion's defaults (TLS
# certificate stores for the cloud backends). From `rustc --print
# native-static-libs`; Windows list untested.
if(APPLE)
  target_link_libraries(keyshred INTERFACE "-framework Security"
                                           "-framework CoreFoundation" iconv)
elseif(WIN32)
  target_link_libraries(
    keyshred
    INTERFACE ws2_32
              bcrypt
              ntdll
              userenv
              advapi32
              crypt32
              secur32
              ncrypt)
endif()

include_directories(src/include
                    "${KEYSHRED_SOURCE_DIR}/crates/keyshred-ffi/include")

set(EXTENSION_SOURCES src/keyshred_extension.cpp src/keyshred_client.cpp
                      src/keyshred_functions.cpp src/keyshred_reader.cpp)

build_static_extension(${TARGET_NAME} ${EXTENSION_SOURCES})
build_loadable_extension(${TARGET_NAME} " " ${EXTENSION_SOURCES})

# Corrosion names the target after the library: libkeyshred.a -> "keyshred".
# BUILD_LOCAL_INTERFACE keeps it out of DuckDB's install and export sets.
target_link_libraries(${EXTENSION_NAME} $<BUILD_LOCAL_INTERFACE:keyshred>)
target_link_libraries(${LOADABLE_EXTENSION_NAME}
                      $<BUILD_LOCAL_INTERFACE:keyshred>)

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
