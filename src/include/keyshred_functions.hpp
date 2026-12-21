// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "duckdb.hpp"

namespace duckdb {

//! Register keyshred_version, keyshred_encrypt, keyshred_decrypt,
//! keyshred_decrypt_varchar, keyshred_is_erased, keyshred_forget,
//! keyshred_hold and keyshred_release.
void RegisterKeyShredFunctions(ExtensionLoader &loader);

} // namespace duckdb
