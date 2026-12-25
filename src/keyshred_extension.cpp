// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#define DUCKDB_EXTENSION_MAIN

#include "keyshred_extension.hpp"

#include "keyshred_client.hpp"
#include "keyshred_functions.hpp"
#include "keyshred_reader.hpp"

#include "duckdb.hpp"

namespace duckdb {

static void LoadInternal(ExtensionLoader &loader) {
	RegisterKeyShredSettings(loader.GetDatabaseInstance());
	RegisterKeyShredFunctions(loader);
	RegisterKeyShredReader(loader);
}

void KeyshredExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}

std::string KeyshredExtension::Name() {
	return "keyshred";
}

std::string KeyshredExtension::Version() const {
#ifdef EXT_VERSION_KEYSHRED
	return EXT_VERSION_KEYSHRED;
#else
	return KEYSHRED_DUCKDB_VERSION;
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(keyshred, loader) {
	duckdb::LoadInternal(loader);
}
}
