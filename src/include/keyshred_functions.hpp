// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "duckdb.hpp"

namespace duckdb {

//! Register keyshred_version, keyshred_decrypt, keyshred_decrypt_varchar and
//! keyshred_is_erased.
void RegisterKeyShredFunctions(ExtensionLoader &loader);

} // namespace duckdb
