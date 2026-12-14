// SPDX-FileCopyrightText: 2019-2023 thestr4ng3r
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef R2GHIDRA_R2ARCHITECTURE_H
#define R2GHIDRA_R2ARCHITECTURE_H

#include "sleigh_arch.hh"
#include "architecture.hh"

#include "RCoreMutex.h"
#include <set>

using namespace ghidra;

class R2TypeFactory;
typedef struct r_core_t RCore;

class R2Architecture : public SleighArchitecture {
private:
	RCoreMutex coreMutex;

	R2TypeFactory *r2TypeFactory_ = nullptr;
	std::map<std::string, VarnodeData> registers;
	std::map<std::string, ProtoModel *> r2CCModels;
	std::vector<std::string> warnings;

	bool rawptr = false;
	RAnalFunction *const skipInvalidIn;
	std::set<ut64> skippedInvalid;

	void loadRegisters(const Translate *translate);
	const VarnodeData *registerVarnodeFromR2Reg(const char *regname);
	ProtoModel *buildProtoModelFromR2CC(const char *cc);

public:
	explicit R2Architecture(RCore *core, const std::string &sleigh_id, RAnalFunction *skipInvalidIn = nullptr);
	~R2Architecture() override;

	RCoreMutex *getCore() { return &coreMutex; }

	R2TypeFactory *getTypeFactory() const { return r2TypeFactory_; }

	ProtoModel *protoModelFromR2CC(const char *cc);
	Address registerAddressFromR2Reg(const char *regname);
	std::string registerNameFromAddress(const Address &addr, int4 size);

	void addWarning(const std::string &warning)	{ warnings.push_back(warning); }
	const std::vector<std::string> getWarnings() const { return warnings; }
	ContextDatabase *getContextDatabase();
	static void collectSpecFiles(std::ostream &errs);
	static const std::vector<LanguageDescription> &getLanguageDescriptions();

	void setRawPtr(bool rawptr) { this->rawptr = rawptr; }
	const std::set<ut64> &getSkippedInvalid() const { return skippedInvalid; }

protected:
	Translate *buildTranslator(DocumentStorage &store) override;
	void buildLoader(DocumentStorage &store) override;
	Scope *buildDatabase(DocumentStorage &store) override;
	PcodeInjectLibrary *buildPcodeInjectLibrary() override;
	void buildTypegrp(DocumentStorage &store) override;
	void buildCoreTypes(DocumentStorage &store) override;
	void buildCommentDB(DocumentStorage &store) override;
	void buildConstantPool(DocumentStorage &store) override;
	void postSpecFile() override;
	void buildAction(DocumentStorage &store) override;
};

#endif //R2GHIDRA_R2ARCHITECTURE_H
