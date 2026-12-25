// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#include "keyshred_reader.hpp"

#include "keyshred_client.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/sql_identifier.hpp"
#include "duckdb/function/replacement_scan.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/subqueryref.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "yyjson.hpp"

#include <set>

using namespace duckdb_yyjson; // NOLINT

namespace duckdb {

namespace {

//! An encrypted column and whether its original type was text.
struct EncryptedColumn {
	string name;
	bool text;
};

//! Where the values of a KeyShred file get their context, from its metadata.
struct FileLayout {
	string table;
	string subject;
	vector<EncryptedColumn> columns;
};

//! The parsed JSON from ks_arrow_schema_info, freed on scope exit.
class SchemaInfo {
public:
	explicit SchemaInfo(const string &json) {
		doc = yyjson_read(json.c_str(), json.size(), 0);
		if (!doc) {
			throw InternalException("keyshred: cannot parse the schema description");
		}
	}
	~SchemaInfo() {
		yyjson_doc_free(doc);
	}
	SchemaInfo(const SchemaInfo &) = delete;
	SchemaInfo &operator=(const SchemaInfo &) = delete;

	yyjson_val *Root() const {
		return yyjson_doc_get_root(doc);
	}

private:
	yyjson_doc *doc;
};

//! The schema description of one ARROW:schema entry, as JSON text.
string DescribeArrowSchema(const string &arrow_schema) {
	char *info = nullptr;
	auto rc = ks_arrow_schema_info(const_data_ptr_cast(arrow_schema.data()), arrow_schema.size(), &info);
	if (rc != KS_OK) {
		ThrowKeyShredError(rc, "keyshred");
	}
	string json(info);
	ks_string_free(info);
	return json;
}

//! The layout of a description with encrypted columns, or nullptr for none.
unique_ptr<FileLayout> ParseLayout(const string &json, const string &path) {
	SchemaInfo info(json);
	auto root = info.Root();
	auto columns = yyjson_obj_get(root, "columns");
	if (!yyjson_is_arr(columns) || yyjson_arr_size(columns) == 0) {
		return nullptr;
	}
	auto table = yyjson_obj_get(root, "table");
	auto subject = yyjson_obj_get(root, "subject");
	if (!yyjson_is_str(table) || !yyjson_is_str(subject)) {
		throw InvalidInputException("keyshred: '%s' has encrypted columns but no keyshred.table or keyshred.subject "
		                            "metadata (a tool may have dropped it); read it with read_parquet and "
		                            "keyshred_decrypt instead",
		                            path);
	}
	auto layout = make_uniq<FileLayout>();
	layout->table = yyjson_get_str(table);
	layout->subject = yyjson_get_str(subject);
	size_t idx, max;
	yyjson_val *column;
	yyjson_arr_foreach(columns, idx, max, column) {
		auto name = yyjson_obj_get(column, "name");
		auto original = yyjson_obj_get(column, "original_type");
		if (!yyjson_is_str(name)) {
			throw InternalException("keyshred: column without a name in the schema description");
		}
		// Without an original type (metadata lost), values are returned as binary.
		string type = yyjson_is_str(original) ? yyjson_get_str(original) : "";
		bool text = type == "Utf8" || type == "LargeUtf8" || type == "Utf8View";
		layout->columns.push_back({yyjson_get_str(name), text});
	}
	return layout;
}

//! The KeyShred layout shared by every file matched by `path`, or nullptr if
//! none has encrypted columns. With `quiet`, a file that cannot be read gives
//! nullptr, so the Parquet reader reports the problem itself.
unique_ptr<FileLayout> ReadLayout(ClientContext &context, const string &path, bool quiet) {
	// The binder holds this context: read the footers through a connection of its own.
	Connection con(*context.db);
	auto literal = SQLString::ToString(path);
	auto result = con.Query("SELECT f.file_name, k.value FROM parquet_file_metadata(" + literal +
	                        ") f LEFT JOIN (SELECT file_name, value FROM parquet_kv_metadata(" + literal +
	                        ") WHERE key = 'ARROW:schema'::BLOB) k USING (file_name) ORDER BY f.file_name");
	if (result->HasError()) {
		if (quiet) {
			return nullptr;
		}
		result->ThrowError("read_keyshred: ");
	}

	std::set<string> layouts;
	idx_t plain_files = 0;
	string first_encrypted;
	for (auto &row : *result) {
		auto file = row.GetBaseValue(0).ToString();
		auto arrow_schema = row.GetBaseValue(1);
		string json;
		if (!arrow_schema.IsNull()) {
			json = DescribeArrowSchema(StringValue::Get(arrow_schema));
		}
		if (json.empty() || !ParseLayout(json, file)) {
			plain_files++;
			continue;
		}
		if (first_encrypted.empty()) {
			first_encrypted = file;
		}
		layouts.insert(json);
	}
	if (layouts.empty()) {
		return nullptr;
	}
	if (layouts.size() > 1 || plain_files > 0) {
		throw InvalidInputException("keyshred: the files matched by '%s' do not all have the same encrypted columns, "
		                            "table and subject column; read them separately",
		                            path);
	}
	return ParseLayout(*layouts.begin(), first_encrypted);
}

//! SELECT * REPLACE (keyshred_decrypt...(col, subject, 'table', 'col') AS col, ...) FROM read_parquet(path).
string DecryptingQuery(const string &path, const FileLayout &layout) {
	string replace;
	for (auto &column : layout.columns) {
		if (!replace.empty()) {
			replace += ", ";
		}
		auto name = SQLIdentifier::ToString(column.name);
		replace += StringUtil::Format("%s(%s, %s, %s, %s) AS %s",
		                              column.text ? "keyshred_decrypt_varchar" : "keyshred_decrypt", name,
		                              SQLIdentifier::ToString(layout.subject), SQLString::ToString(layout.table),
		                              SQLString::ToString(column.name), name);
	}
	return "SELECT * REPLACE (" + replace + ") FROM read_parquet(" + SQLString::ToString(path) + ")";
}

unique_ptr<SubqueryRef> ParseSubquery(ClientContext &context, const string &query) {
	Parser parser(context);
	parser.ParseQuery(query);
	if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
		throw InternalException("keyshred: generated query is not one SELECT");
	}
	auto select = unique_ptr_cast<SQLStatement, SelectStatement>(std::move(parser.statements[0]));
	return make_uniq<SubqueryRef>(std::move(select));
}

//! SELECT * FROM 'customers.parquet': decrypt when the file has KeyShred
//! metadata, otherwise leave it to the Parquet reader.
unique_ptr<TableRef> KeyShredReplacementScan(ClientContext &context, ReplacementScanInput &input,
                                             optional_ptr<ReplacementScanData> data) {
	auto path = ReplacementScan::GetFullPath(input);
	if (!ReplacementScan::CanReplace(path, {"parquet"})) {
		return nullptr;
	}
	auto layout = ReadLayout(context, path, true);
	if (!layout) {
		return nullptr;
	}
	auto subquery = ParseSubquery(context, DecryptingQuery(path, *layout));
	if (!FileSystem::HasGlob(path)) {
		subquery->alias = Identifier(FileSystem::GetFileSystem(context).ExtractBaseName(path));
	}
	return std::move(subquery);
}

unique_ptr<TableRef> ReadKeyShredBindReplace(ClientContext &context, TableFunctionBindInput &input) {
	if (input.inputs[0].IsNull()) {
		throw BinderException("read_keyshred: the path must not be NULL");
	}
	auto path = input.inputs[0].ToString();
	auto layout = ReadLayout(context, path, false);
	auto query =
	    layout ? DecryptingQuery(path, *layout) : "SELECT * FROM read_parquet(" + SQLString::ToString(path) + ")";
	return std::move(ParseSubquery(context, query));
}

//! Puts the replacement scan in front of the Parquet reader's: connection
//! scans are consulted before the database-wide ones. Only call it on the
//! connection's own thread: its configuration is not locked.
void AddReplacementScan(ClientContext &context) {
	for (auto &scan : context.config.replacement_scans) {
		if (scan->function == KeyShredReplacementScan) {
			return;
		}
	}
	context.config.replacement_scans.push_back(make_shared_ptr<ReplacementScan>(KeyShredReplacementScan));
}

//! Added to connections that were open when the extension loaded: each adds
//! the scan itself when its next query or statement begins.
class ReplacementScanInstaller : public ClientContextState {
public:
	static constexpr const char *KEY = "keyshred_replacement_scan";

	void QueryBegin(ClientContext &context) override {
		AddReplacementScan(context);
	}
	void StatementBegin(ClientContext &context) override {
		AddReplacementScan(context);
	}
};

//! New connections get the scan as they open, before any query.
class KeyShredConnectionCallback : public ExtensionCallback {
public:
	void OnConnectionOpened(ClientContext &context) override {
		AddReplacementScan(context);
	}
};

} // namespace

void RegisterKeyShredReader(ExtensionLoader &loader) {
	TableFunction read_keyshred("read_keyshred", {LogicalType::VARCHAR}, nullptr, nullptr);
	read_keyshred.bind_replace = ReadKeyShredBindReplace;
	loader.RegisterFunction(read_keyshred);

	auto &db = loader.GetDatabaseInstance();
	ExtensionCallback::Register(DBConfig::GetConfig(db), make_shared_ptr<KeyShredConnectionCallback>());
	// Other connections may be running queries now: never change their
	// configuration from this thread.
	for (auto &context : ConnectionManager::Get(db).GetConnectionList()) {
		context->registered_state->GetOrCreate<ReplacementScanInstaller>(ReplacementScanInstaller::KEY);
	}
}

} // namespace duckdb
