// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#include "keyshred_client.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/storage/object_cache.hpp"

namespace duckdb {

namespace {

//! Per-database state in the object cache: the open client and the settings
//! it was opened with. Destroyed (closing the client) with the database.
class KeyShredState : public ObjectCacheEntry {
public:
	static string ObjectType() {
		return "keyshred_state";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		// Never evicted: the client holds the key cache and runtime.
		return optional_idx();
	}

	mutex lock;
	string config_key;
	shared_ptr<KeyShredClient> client;
};

string Setting(ClientContext &context, const char *name) {
	Value value;
	if (!context.TryGetCurrentSetting(Identifier(name), value) || value.IsNull()) {
		return string();
	}
	return value.ToString();
}

//! A local path as a file:// or dev:// URL with an absolute path, as the
//! library requires; relative paths are taken from the working directory.
string LocalUrl(FileSystem &fs, const string &scheme, const string &path) {
	auto absolute = fs.ExpandPath(path);
	if (!fs.IsPathAbsolute(absolute)) {
		absolute = fs.JoinPath(fs.GetWorkingDirectory(), absolute);
	}
	// file:///var/... on Unix, file:///C:/... on Windows.
	return scheme + (StringUtil::StartsWith(absolute, "/") ? "://" : ":///") + absolute;
}

//! `url` with a relative file:// or dev:// path made absolute; others unchanged.
string ResolveUrl(FileSystem &fs, const string &url) {
	for (auto scheme : {"file", "dev"}) {
		auto prefix = string(scheme) + "://";
		if (StringUtil::StartsWith(url, prefix)) {
			return LocalUrl(fs, scheme, url.substr(prefix.size()));
		}
	}
	return url;
}

} // namespace

void RegisterKeyShredSettings(DatabaseInstance &db) {
	auto &config = DBConfig::GetConfig(db);
	config.AddExtensionOption("keyshred_key_store",
	                          "KeyShred key-store URL (s3://, gs://, az://, file:///). Empty: local development store",
	                          LogicalType::VARCHAR, Value(""), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("keyshred_audit", "KeyShred audit-log URL; must differ from keyshred_key_store",
	                          LogicalType::VARCHAR, Value(""), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("keyshred_kms", "KeyShred KMS URL (aws-kms://<arn>, dev:///path)", LogicalType::VARCHAR,
	                          Value(""), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("keyshred_actor", "Who is acting, recorded in every KeyShred audit entry",
	                          LogicalType::VARCHAR, Value("duckdb"), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "keyshred_local_dir",
	    "Folder of a local development store (as made by the Python package's Client.local), used when "
	    "keyshred_key_store is empty",
	    LogicalType::VARCHAR, Value(".keyshred"), nullptr, SetScope::GLOBAL);
	config.AddExtensionOption("keyshred_purpose",
	                          "Why plaintext is needed; required to decrypt and written to the audit log",
	                          LogicalType::VARCHAR, Value(""));
}

shared_ptr<KeyShredClient> GetKeyShredClient(ClientContext &context) {
	auto key_store = Setting(context, "keyshred_key_store");
	auto audit = Setting(context, "keyshred_audit");
	auto kms = Setting(context, "keyshred_kms");
	auto actor = Setting(context, "keyshred_actor");
	auto local_dir = Setting(context, "keyshred_local_dir");
	// '\n' cannot appear in a setting typed on one line; it separates fields.
	auto config_key = key_store + "\n" + audit + "\n" + kms + "\n" + actor + "\n" + local_dir;

	auto &cache = ObjectCache::GetObjectCache(context);
	auto state = cache.GetOrCreate<KeyShredState>(KeyShredState::ObjectType());
	if (!state) {
		throw InternalException("keyshred: object cache entry has the wrong type");
	}
	lock_guard<mutex> guard(state->lock);
	if (state->client && state->config_key == config_key) {
		return state->client;
	}

	auto &fs = FileSystem::GetFileSystem(context);
	string store_url, audit_url, kms_url;
	if (key_store.empty()) {
		if (!audit.empty() || !kms.empty()) {
			throw InvalidInputException("keyshred: set keyshred_key_store as well as keyshred_audit and keyshred_kms");
		}
		if (local_dir.empty()) {
			throw InvalidInputException("keyshred: keyshred_local_dir must not be empty");
		}
		// The layout of a local development store (Python's Client.local). Development only.
		store_url = LocalUrl(fs, "file", fs.JoinPath(local_dir, "store"));
		audit_url = LocalUrl(fs, "file", fs.JoinPath(local_dir, "audit"));
		kms_url = LocalUrl(fs, "dev", fs.JoinPath(local_dir, "dev-master.key"));
	} else {
		if (audit.empty() || kms.empty()) {
			throw InvalidInputException(
			    "keyshred: keyshred_audit and keyshred_kms are required with keyshred_key_store");
		}
		store_url = ResolveUrl(fs, key_store);
		audit_url = ResolveUrl(fs, audit);
		kms_url = ResolveUrl(fs, kms);
	}
	ks_client_config cfg;
	cfg.key_store = store_url.c_str();
	cfg.audit = audit_url.c_str();
	cfg.kms = kms_url.c_str();
	cfg.actor = actor.c_str();
	cfg.cache_ttl_seconds = -1;
	cfg.allow_unverified_versioning = 0;
	// Reading only: never create a store, so a mistyped location fails instead
	// of every value reading as erased.
	ks_client *handle = nullptr;
	auto rc = ks_client_open_existing(&cfg, &handle);
	if (rc != KS_OK) {
		ThrowKeyShredError(rc, "keyshred");
	}
	// Threads still using the previous client keep it alive until they finish.
	state->client = make_shared_ptr<KeyShredClient>(handle);
	state->config_key = config_key;
	return state->client;
}

void ThrowKeyShredError(int32_t rc, const string &what) {
	string detail = ks_last_error();
	switch (rc) {
	case KS_ERR_AUTHENTICATION_FAILED:
		throw InvalidInputException("%s: a value failed authentication: it was moved from another table, column or "
		                            "subject, or altered",
		                            what);
	case KS_ERR_TOO_SHORT:
	case KS_ERR_UNSUPPORTED_VERSION:
	case KS_ERR_UNSUPPORTED_MODE:
		throw InvalidInputException("%s: the value is not a KeyShred ciphertext (format v1)", what);
	case KS_ERR_INVALID_ARGUMENT:
	case KS_ERR_CONFIG:
		throw InvalidInputException("%s: %s", what, detail);
	case KS_ERR_KEY_ACCESS:
		throw IOException("%s: key access failed: %s", what, detail);
	default:
		throw IOException("%s: KeyShred error %d: %s", what, rc, detail);
	}
}

} // namespace duckdb
