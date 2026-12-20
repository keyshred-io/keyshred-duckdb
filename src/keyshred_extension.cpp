#define DUCKDB_EXTENSION_MAIN

#include "keyshred_extension.hpp"
#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/function/scalar_function.hpp"
#include <duckdb/parser/parsed_data/create_scalar_function_info.hpp>

// OpenSSL linked through vcpkg
#include <openssl/opensslv.h>

namespace duckdb {

inline void KeyshredScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &name_vector = args.data[0];
	UnaryExecutor::Execute<string_t, string_t>(name_vector, result, args.size(), [&](string_t name) {
		return StringVector::AddString(result, "...........🦆 " + name.GetString());
	});
}

inline void KeyshredOpenSSLVersionScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &name_vector = args.data[0];
	UnaryExecutor::Execute<string_t, string_t>(name_vector, result, args.size(), [&](string_t name) {
		return StringVector::AddString(result, "Keyshred " + name.GetString() + ", my linked OpenSSL version is " +
		                                           OPENSSL_VERSION_TEXT);
	});
}

static void LoadInternal(ExtensionLoader &loader) {
	// Register a scalar function
	auto keyshred_scalar_function =
	    ScalarFunction("keyshred", {LogicalType::VARCHAR}, LogicalType::VARCHAR, KeyshredScalarFun);

	loader.RegisterFunction(keyshred_scalar_function);

	// Register another scalar function
	auto keyshred_openssl_version_scalar_function = ScalarFunction("keyshred_openssl_version", {LogicalType::VARCHAR},
	                                                             LogicalType::VARCHAR, KeyshredOpenSSLVersionScalarFun);
	loader.RegisterFunction(keyshred_openssl_version_scalar_function);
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
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(keyshred, loader) {
	duckdb::LoadInternal(loader);
}
}
