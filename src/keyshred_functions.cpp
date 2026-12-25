// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#include "keyshred_functions.hpp"

#include "keyshred_client.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/vector/flat_vector.hpp"
#include "duckdb/common/vector/vector_iterator.hpp"
#include "duckdb/common/vector/vector_writer.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "utf8proc_wrapper.hpp"

namespace duckdb {

namespace {

//! Constant arguments of the decrypting functions: table and column are bound
//! into every ciphertext, purpose goes to the audit log.
struct ColumnBindData : public FunctionData {
	ColumnBindData(string table_p, string column_p, string purpose_p)
	    : table(std::move(table_p)), column(std::move(column_p)), purpose(std::move(purpose_p)) {
	}
	string table;
	string column;
	string purpose;

	unique_ptr<FunctionData> Copy() const override {
		return make_uniq<ColumnBindData>(table, column, purpose);
	}
	bool Equals(const FunctionData &other_p) const override {
		auto &other = other_p.Cast<ColumnBindData>();
		return table == other.table && column == other.column && purpose == other.purpose;
	}
};

string ConstantText(BindScalarFunctionInput &input, idx_t index, const char *what) {
	auto value = input.TryGetConstant(index);
	if (!value || value->IsNull()) {
		throw BinderException("keyshred: '%s' must be a constant, non-NULL string (it is bound into the ciphertext)",
		                      what);
	}
	auto text = value->ToString();
	if (text.empty()) {
		throw BinderException("keyshred: '%s' must not be empty", what);
	}
	return text;
}

unique_ptr<FunctionData> BindDecrypt(BindScalarFunctionInput &input) {
	auto table = ConstantText(input, 2, "table");
	auto column = ConstantText(input, 3, "column");
	Value purpose;
	auto &context = input.GetClientContext();
	string trimmed;
	if (context.TryGetCurrentSetting("keyshred_purpose", purpose) && !purpose.IsNull()) {
		trimmed = purpose.ToString();
		StringUtil::Trim(trimmed);
	}
	if (trimmed.empty()) {
		throw InvalidInputException("keyshred: decrypting needs a stated purpose for the audit log, for example "
		                            "SET keyshred_purpose = 'support case 991'");
	}
	return make_uniq<ColumnBindData>(std::move(table), std::move(column), purpose.ToString());
}

//! The rows of a chunk that have a value, in the layout the C interface
//! takes. Owns everything the pointers refer to (the vector iterators, which
//! may hold materialised data, and integer subject ids rendered as text), so
//! it must outlive the FFI call. Subject ids are bytes: text as UTF-8, blobs
//! raw, integers as decimal digits (the KeyShred rule for integer subjects).
class Batch {
public:
	Batch(DataChunk &args, const char *what) : values(args.data[0].Values<string_t>()) {
		auto count = args.size();
		auto &subject_vector = args.data[1];
		rows.reserve(count);
		subjects.reserve(count);
		ciphertexts.reserve(count);
		switch (subject_vector.GetType().id()) {
		case LogicalTypeId::VARCHAR:
		case LogicalTypeId::BLOB:
			text_subjects = make_uniq<VectorIterator<string_t>>(subject_vector);
			break;
		case LogicalTypeId::BIGINT:
			Integers<int64_t>(subject_vector, count);
			break;
		case LogicalTypeId::UBIGINT:
			Integers<uint64_t>(subject_vector, count);
			break;
		default:
			throw InternalException("keyshred: unexpected subject id type %s", subject_vector.GetType().ToString());
		}
		for (idx_t i = 0; i < count; i++) {
			auto entry = values[i];
			if (!entry.IsValid()) {
				continue;
			}
			ks_bytes subject;
			if (!SubjectAt(i, subject)) {
				throw InvalidInputException("%s: the subject id is NULL in a row whose value is not NULL", what);
			}
			rows.push_back(i);
			subjects.push_back(subject);
			ciphertexts.push_back(Bytes(entry.GetValue()));
		}
	}
	Batch(const Batch &) = delete;
	Batch &operator=(const Batch &) = delete;

	vector<idx_t> rows;
	vector<ks_bytes> subjects;
	vector<ks_bytes> ciphertexts;

private:
	//! Points into the vector's own storage: never take a copy of an inlined string_t.
	static ks_bytes Bytes(const string_t &s) {
		return {const_data_ptr_cast(s.GetData()), s.GetSize()};
	}

	template <class T>
	void Integers(const Vector &vector, idx_t count) {
		// Sized once, so pointers into it stay valid.
		int_subjects.resize(count);
		int_valid.assign(count, false);
		auto ints = vector.Values<T>();
		for (idx_t i = 0; i < count; i++) {
			auto entry = ints[i];
			if (entry.IsValid()) {
				int_subjects[i] = std::to_string(entry.GetValue());
				int_valid[i] = true;
			}
		}
	}

	bool SubjectAt(idx_t i, ks_bytes &out) const {
		if (text_subjects) {
			auto entry = (*text_subjects)[i];
			if (!entry.IsValid()) {
				return false;
			}
			out = Bytes(entry.GetValue());
			return true;
		}
		if (!int_valid[i]) {
			return false;
		}
		out = {const_data_ptr_cast(int_subjects[i].data()), int_subjects[i].size()};
		return true;
	}

	VectorIterator<string_t> values;
	unique_ptr<VectorIterator<string_t>> text_subjects;
	vector<string> int_subjects;
	vector<bool> int_valid;
};

//! A ks_result, freed (and its plaintext overwritten) on scope exit.
struct Result {
	~Result() {
		ks_result_free(result);
	}
	void View() {
		size_t n = 0;
		if (ks_result_view(result, &data, &offsets, &erased, &n) != KS_OK) {
			throw InternalException("keyshred: cannot read result");
		}
		count = n;
	}
	bool IsErased(idx_t k) const {
		return erased && erased[k];
	}
	string_t Get(idx_t k) const {
		auto begin = offsets[k];
		return string_t(const_char_ptr_cast(data + begin), UnsafeNumericCast<uint32_t>(offsets[k + 1] - begin));
	}

	ks_result *result = nullptr;
	const uint8_t *data = nullptr;
	const size_t *offsets = nullptr;
	const uint8_t *erased = nullptr;
	idx_t count = 0;
};

const ColumnBindData &GetBindData(ExpressionState &state) {
	auto &expr = state.expr.Cast<BoundFunctionExpression>();
	return expr.BindInfo()->Cast<ColumnBindData>();
}

enum class DecryptOutput { BLOB, VARCHAR, IS_ERASED };

template <DecryptOutput OUTPUT>
void DecryptFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	const char *what = OUTPUT == DecryptOutput::BLOB      ? "keyshred_decrypt"
	                   : OUTPUT == DecryptOutput::VARCHAR ? "keyshred_decrypt_varchar"
	                                                      : "keyshred_is_erased";
	auto &info = GetBindData(state);
	auto count = args.size();
	Batch batch(args, what);

	Result out;
	if (!batch.rows.empty()) {
		auto client = GetKeyShredClient(state.GetContext());
		auto rc = ks_decrypt_batch(client->Get(), const_data_ptr_cast(info.table.data()), info.table.size(),
		                           const_data_ptr_cast(info.column.data()), info.column.size(),
		                           const_data_ptr_cast(info.purpose.data()), info.purpose.size(), batch.subjects.data(),
		                           batch.ciphertexts.data(), batch.rows.size(), &out.result);
		if (rc != KS_OK) {
			ThrowKeyShredError(rc, what);
		}
		out.View();
	}

	if (OUTPUT == DecryptOutput::IS_ERASED) {
		auto writer = FlatVector::Writer<bool>(result, count);
		idx_t k = 0;
		for (idx_t i = 0; i < count; i++) {
			if (k < batch.rows.size() && batch.rows[k] == i) {
				writer.WriteValue(out.IsErased(k));
				k++;
			} else {
				writer.WriteNull();
			}
		}
		return;
	}

	auto writer = FlatVector::Writer<string_t>(result, count);
	idx_t k = 0;
	for (idx_t i = 0; i < count; i++) {
		if (k < batch.rows.size() && batch.rows[k] == i) {
			if (out.IsErased(k)) {
				writer.WriteNull();
			} else {
				auto value = out.Get(k);
				if (OUTPUT == DecryptOutput::VARCHAR && !Utf8Proc::IsValid(value.GetData(), value.GetSize())) {
					throw InvalidInputException("%s: the decrypted value is not valid UTF-8; use keyshred_decrypt",
					                            what);
				}
				writer.WriteValue(value);
			}
			k++;
		} else {
			writer.WriteNull();
		}
	}
}

void VersionFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto text = StringUtil::Format("keyshred-duckdb %s, libkeyshred %s, encryption format v1", KEYSHRED_DUCKDB_VERSION,
	                               ks_version());
	result.Reference(Value(text), count_t(args.size()));
}

const vector<LogicalType> &SubjectTypes() {
	static const vector<LogicalType> types {LogicalType::VARCHAR, LogicalType::BLOB, LogicalType::BIGINT,
	                                        LogicalType::UBIGINT};
	return types;
}

ScalarFunctionSet ColumnFunctionSet(const string &name, const vector<LogicalType> &value_types,
                                    const LogicalType &return_type, scalar_function_t function,
                                    bind_scalar_function_t bind) {
	ScalarFunctionSet set {Identifier(name)};
	for (auto &value_type : value_types) {
		for (auto &subject_type : SubjectTypes()) {
			ScalarFunction fun({value_type, subject_type, LogicalType::VARCHAR, LogicalType::VARCHAR}, return_type,
			                   function, bind);
			// Key lookups and audit entries: never fold or deduplicate.
			fun.SetVolatile();
			// Authentication and key-access failures raise errors.
			fun.SetFallible();
			// A value with a NULL subject is an error, not a silent NULL.
			fun.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
			set.AddFunction(fun);
		}
	}
	return set;
}

} // namespace

void RegisterKeyShredFunctions(ExtensionLoader &loader) {
	ScalarFunction version("keyshred_version", {}, LogicalType::VARCHAR, VersionFunction);
	loader.RegisterFunction(version);

	auto blob = vector<LogicalType> {LogicalType::BLOB};
	loader.RegisterFunction(ColumnFunctionSet("keyshred_decrypt", blob, LogicalType::BLOB,
	                                          DecryptFunction<DecryptOutput::BLOB>, BindDecrypt));
	loader.RegisterFunction(ColumnFunctionSet("keyshred_decrypt_varchar", blob, LogicalType::VARCHAR,
	                                          DecryptFunction<DecryptOutput::VARCHAR>, BindDecrypt));
	loader.RegisterFunction(ColumnFunctionSet("keyshred_is_erased", blob, LogicalType::BOOLEAN,
	                                          DecryptFunction<DecryptOutput::IS_ERASED>, BindDecrypt));
}

} // namespace duckdb
