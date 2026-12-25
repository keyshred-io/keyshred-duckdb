// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "duckdb.hpp"
#include "keyshred.h"

namespace duckdb {

//! Version of this extension (the Rust library reports its own).
#define KEYSHRED_DUCKDB_VERSION "0.1.0"

//! Owns one KeyShred client (ks_client). Thread-safe: shared by all threads.
class KeyShredClient {
public:
	explicit KeyShredClient(ks_client *client_p) : client(client_p) {
	}
	~KeyShredClient() {
		ks_client_free(client);
	}
	KeyShredClient(const KeyShredClient &) = delete;
	KeyShredClient &operator=(const KeyShredClient &) = delete;

	const ks_client *Get() const {
		return client;
	}

private:
	ks_client *client;
};

//! Register the keyshred_* settings.
void RegisterKeyShredSettings(DatabaseInstance &db);

//! The database's client, opened on first use from the keyshred_* settings.
//! The key store and audit log must already exist.
shared_ptr<KeyShredClient> GetKeyShredClient(ClientContext &context);

//! Throw a DuckDB exception for a failed KeyShred call. `what` names the SQL
//! function. Messages never contain plaintext, keys or subject ids.
[[noreturn]] void ThrowKeyShredError(int32_t rc, const string &what);

} // namespace duckdb
