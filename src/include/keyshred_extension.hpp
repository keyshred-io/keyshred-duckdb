// Copyright 2026 DataToGo Limited
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "duckdb.hpp"

namespace duckdb {

class KeyshredExtension : public Extension {
public:
	void Load(ExtensionLoader &db) override;
	std::string Name() override;
	std::string Version() const override;
};

} // namespace duckdb
