// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "duckdb.hpp"

namespace duckdb {

//! Register read_keyshred and the replacement scan that decrypts KeyShred
//! Parquet files read as SELECT * FROM 'file.parquet'.
void RegisterKeyShredReader(ExtensionLoader &loader);

} // namespace duckdb
