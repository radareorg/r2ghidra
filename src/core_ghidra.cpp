// SPDX-FileCopyrightText: 2019-2026 thestr4ng3r, pancake
// SPDX-License-Identifier: LGPL-3.0-only

#include "R2Architecture.h"
#include "CodeXMLParse.h"
#include "PcodeXmlEncode.h"
#include "R2PrintC.h"
#include "SleighAsm.h"
#include "ArchMap.h"
#include "PcodeFixupPreprocessor.h"
#include "R2Utils.h"
#include "r2harvest.h"
#include "r2ghidra.h"
#include <r_core.h>

// Windows clash
#ifdef restrict
#undef restrict
#endif

#include <libdecomp.hh>

#if R2__UNIX__ && !defined(__wasi__)
#include <errno.h>
#include <poll.h>
#include <sys/wait.h>
#endif

#include <vector>
#include <map>
#include <mutex>

#undef DEBUG_EXCEPTIONS

#ifndef R_LIB_ABIVERSION
#define R_LIB_ABIVERSION R2_ABIVERSION
#endif

typedef bool (*ConfigVarCb)(void *user, void *data);

struct ConfigVar {
private:
	static std::vector<const ConfigVar *> vars_all;
	const std::string name;
	const char * const defval;
	const char * const desc;
	ConfigVarCb callback;
public:
	ConfigVar(const char *var, const char *defval, const char *desc, ConfigVarCb callback = nullptr)
		: name(std::string("r2ghidra") + "." + var), defval(defval), desc(desc), callback(callback) { vars_all.push_back(this); }

	const char *GetName() const { return name.c_str (); }
	const char *GetDefault () const { return defval; }
	const char *GetDesc() const { return desc; }
	ConfigVarCb GetCallback() const	{ return callback; }

	ut64 GetInt(RConfig *cfg) const	{ return r_config_get_i (cfg, name.c_str ()); }
	bool GetBool(RConfig *cfg) const { return GetInt (cfg) != 0; }
	std::string GetString(RConfig *cfg) const { return r_config_get (cfg, name.c_str ()); }
	void Set(RConfig *cfg, const char *s) const { r_config_set (cfg, name.c_str (), s); }
	static const std::vector<const ConfigVar *> &GetAll() { return vars_all; }
};

std::vector<const ConfigVar *> ConfigVar::vars_all;

std::string findGhidraCompiler(RCore *core, const char *bin_compiler);
bool SleighHomeConfig(void *user, void *data);
bool ConfigCompiler(void *user, void *data);

#define CV static const ConfigVar
CV cfg_var_sleighhome ("sleighhome",  "",         "SLEIGHHOME", SleighHomeConfig);
CV cfg_var_sleighid   ("lang",        "",         "Custom Sleigh ID to override auto-detection (e.g. x86:LE:32:default)");
CV cfg_var_anal       ("vars",        "true",     "Honor local variable / argument analysis from r2");
CV cfg_var_cmt_cpp    ("cmt.cpp",     "true",     "C++ comment style");
CV cfg_var_cmt_indent ("cmt.indent",  "4",        "Comment indent");
#if 0
CV cfg_var_nl_brace   ("nl.brace",    "false",    "Newline before opening '{'");
CV cfg_var_nl_else    ("nl.else",     "false",    "Newline before else");
#endif
CV cfg_var_indent     ("indent",      "4",        "Indent increment");
CV cfg_var_linelen    ("linelen",     "120",      "Max line length");
CV cfg_var_maximplref ("maximplref",  "2",        "Maximum number of references to an expression before showing an explicit variable.");
CV cfg_var_rawptr     ("rawptr",      "true",     "Show unknown globals as raw addresses instead of variables");
CV cfg_var_verbose    ("verbose",     "false",    "Show verbose warning messages while decompiling");
CV cfg_var_casts      ("casts",       "false",    "Show type casts where needed");
CV cfg_var_ccode      ("ccode",       "false",    "Emit clean C identifiers (bare import names, no fcn./sub. prefixes)");
CV cfg_var_deadcode   ("deadcode",    "false",    "Include unused code and removed p-code metadata");
CV cfg_var_fixups     ("fixups",      "false",    "Apply pcode fixups");
CV cfg_var_inline     ("inline",      "true",     "Inline functions marked with the inline attribute");
CV cfg_var_varargs    ("varargs",     "false",    "Recover printf-family varargs from literal format strings");
CV cfg_var_vaformats  ("varargs.formats", "",     "Extra printf-style formatters for vararg recovery (bare names, comma separated)");
CV cfg_var_roprop     ("roprop",      "0",        "Propagate read-only constants (0=off,1=symbols only,2=pointer scan,3=read-only maps,4=force)");
CV cfg_var_timeout    ("timeout",     "0",        "Run decompilation in a separate process and kill it after a specific time");
CV cfg_var_compiler   ("compiler",    "default",  "Select compiler for calling conventions", ConfigCompiler);
CV cfg_var_write_vars ("write.vars",  "true",     "pdgw: write recovered variable names and types");
CV cfg_var_write_sig  ("write.sig",   "true",     "pdgw: write the recovered function signature");


#ifdef __wasi__
// wasi is single-threaded and its libc++ ships without std::recursive_mutex
struct R2GNullMutex {
	void lock() {}
	void unlock() {}
	bool try_lock() { return true; }
};
typedef R2GNullMutex R2GMutex;
#else
typedef std::recursive_mutex R2GMutex;
#endif

static R2GMutex decompiler_mutex;

class DecompilerLock {
private:
	RCore *_core;
public:
	DecompilerLock(RCore *core) : _core (core) {
		if (!decompiler_mutex.try_lock()) {
			void *bed = r_cons_sleep_begin (_core->cons);
			decompiler_mutex.lock ();
			r_cons_sleep_end (_core->cons, bed);
		}
	}

	~DecompilerLock() {
		decompiler_mutex.unlock ();
	}
};

static const char* r2ghidra_help[] = {
	"Usage: " "pdg", "", "# Native Ghidra decompiler plugin",
	"pd:g", "[?]", "# Decompile current function with the Ghidra decompiler",
	"pd:g*", "", "# Decompiled code is returned to r2 as comment",
	"pd:ga", "", "# Side by side two column disasm and decompilation",
	"pd:gd", "", "# Dump the debug XML Dump",
	"pd:gj", "", "# Dump the current decompiled function as JSON",
	"pd:go", "", "# Decompile current function side by side with offsets",
	"pd:gp", "", "# Switch to RAsm and RAnal plugins driven by SLEIGH from Ghidra",
	"pd:gs", "", "# Display loaded Sleigh Languages (alias for pdgL)",
	"pd:gsd", " N", "# Disassemble N instructions with Sleigh and print pcode",
	"pd:gss", "", "# Display automatically matched Sleigh Language ID",
	"pd:gt", "", "# Dump Ghidra's structured control-flow tree",
	"pd:gtj", "", "# Dump Ghidra's structured control-flow tree as JSON",
	"pd:gw", "", "# Decompile and write recovered names, types and signature back into r2",
	"pd:gx", "", "# Dump the XML of the current decompiled function",
	"Environment:", "", "",
	"%SLEIGHHOME" , "", "# Path to ghidra sleigh directory (same as r2ghidra.sleighhome)",
	NULL
};
static void PrintUsage(const RCore *const core) {
#if R_LIB_ABIVERSION >= 125
	r_cons_cmd_help (core->cons, r2ghidra_help);
#else
	r_cons_cmd_help (core->cons, r2ghidra_help, core->print->flags & R_PRINT_FLAGS_COLOR);
#endif
}

enum class DecompileMode {
	DEFAULT,
	XML,
	DEBUG_XML,
	OFFSET,
	STATEMENTS,
	DISASM,
	JSON,
	TREE,
	TREE_JSON,
	WRITE
};

static void ApplyPrintCConfig(RConfig *cfg, PrintC *print_c) {
	if (!print_c) {
		return;
	}
	if (cfg_var_cmt_cpp.GetBool (cfg)) {
		print_c->setCPlusPlusStyleComments ();
	} else {
		print_c->setCStyleComments ();
	}
#if 0
	print_c->setSpaceAfterComma(true);
	print_c->setNewlineBeforeOpeningBrace(cfg_var_nl_brace.GetBool(cfg));
	print_c->setNewlineBeforeElse(cfg_var_nl_else.GetBool(cfg));
	print_c->setNewlineAfterPrototype(false);
#endif
	print_c->setIndentIncrement (cfg_var_indent.GetInt (cfg));
	print_c->setLineCommentIndent (cfg_var_cmt_indent.GetInt (cfg));
	print_c->setMaxLineSize (cfg_var_linelen.GetInt (cfg));
}

static void seedGlobalPointerRegister(R2Architecture &arch, RCore *core, RAnalFunction *function) {
	RArchConfig *acfg = core->rasm->config;
	const char *regname = NULL;
	ut64 value = r_config_get_i (core->config, "anal.gp");
	if (r_str_startswith (acfg->arch, "mips")) {
		// mips recomputes gp from t9 in the PIC prologue, so seed t9 (callee entry by ABI), not =GP
		regname = "t9";
		value = function->addr;
	} else {
		regname = r_reg_alias_getname (core->anal->reg, R_REG_ALIAS_GP);
		if (!regname && r_str_startswith (acfg->arch, "ppc")) {
			// ppc64 TOC base and ppc32 small-data base both live in r2
			regname = "r2";
		}
	}
	if (!regname || !value || value == UT64_MAX) {
		return;
	}
	VarnodeData reg;
	try {
		reg = arch.translate->getRegister (regname);
	} catch (const LowlevelError &) {
		return;
	}
	AddrSpace *space = arch.getDefaultCodeSpace ();
	ContextDatabase *cdb = arch.getContextDatabase ();
	r_anal_function_bbs_foreach_cpp (function, [&](RAnalBlock *bb) {
		TrackedSet &tset = cdb->createSet (Address (space, bb->addr), Address (space, bb->addr + bb->size));
		tset.push_back ({ reg, value });
	});
}

struct PcodeSnapshot {
	struct Operation {
		// The native bank keeps retired operations allocated until analysis is cleared.
		const PcodeOp *native;
		OpCode opcode;
		bool dead = false;

		bool isDead() const { return dead; }
	};
	std::map<SeqNum, Operation> operations;

	void capture(const Funcdata &func) {
		operations.clear ();
		for (auto it = func.beginOpAlive (); it != func.endOpAlive (); ++it) {
			const PcodeOp *op = *it;
			operations.emplace (op->getSeqNum (), Operation { op, op->code () });
		}
	}

	void finish() {
		for (auto &[sequence, operation] : operations) {
			operation.dead = operation.native->isDead ();
			operation.native = nullptr;
		}
	}

	const Operation *findOp(const SeqNum &sequence) const {
		auto it = operations.find (sequence);
		return it == operations.end () ? nullptr : &it->second;
	}
};

static int PerformWithSnapshot(Action &action, Funcdata &func, PcodeSnapshot *snapshot) {
	action.reset (func);
	if (!snapshot) {
		return action.perform (func);
	}
	Action *start = action.getSubAction ("start");
	Action *lifted = action.getSubAction ("constbase");
	if (!start || !lifted) {
		throw LowlevelError ("P-code capture checkpoints are unavailable");
	}
	start->setBreakPoint (Action::break_start, start->getName ());
	lifted->setBreakPoint (Action::break_start, lifted->getName ());
	int res;
	while ((res = action.perform (func)) < 0) {
		if (start->getStatus () == Action::status_breakstarthit) {
			// A restart frees retired ops. Discard pointers before inspecting the new analysis.
			snapshot->operations.clear ();
		} else if (lifted->getStatus () == Action::status_breakstarthit) {
			snapshot->capture (func);
		} else {
			break;
		}
	}
	start->clearBreakPoints ();
	lifted->clearBreakPoints ();
	snapshot->finish ();
	return res;
}

static void PrintPcodeOpJSON(PJ *pj, const SeqNum &sequence, OpCode opcode, bool isDead) {
	pj_o (pj);
	pj_ks (pj, "space", sequence.getAddr ().getSpace ()->getName ().c_str ());
	pj_kn (pj, "offset", sequence.getAddr ().getOffset ());
	pj_kn (pj, "uniq", sequence.getTime ());
	pj_ki (pj, "opcode", opcode);
	pj_kb (pj, "is_dead", isDead);
	pj_end (pj);
}

static void PrintEliminatedXML(std::ostream &stream, const PcodeSnapshot &snapshot) {
	stream << "<eliminated_ops>";
	PcodeXmlEncode encoder (stream, snapshot);
	for (const auto &[sequence, operation] : snapshot.operations) {
		if (operation.isDead ()) {
			encoder.openElement (ELEM_OP);
			encoder.writeSignedInteger (ATTRIB_CODE, operation.opcode);
			sequence.encode (encoder);
			encoder.closeElement (ELEM_OP);
		}
	}
	stream << "</eliminated_ops>";
}

static void PrintCodeJSON(const Funcdata &func, RCodeMeta *code, std::ostream &stream, const PcodeSnapshot *snapshot) {
	PJ *pj = pj_new ();
	if (!pj) {
		throw LowlevelError ("Failed to allocate p-code JSON");
	}
	pj_o (pj);
	pj_ka (pj, "pcode_ops");
	const BlockGraph &blocks = func.getBasicBlocks ();
	for (int4 i = 0; i < blocks.getSize (); i++) {
		const auto *block = static_cast<const BlockBasic *>(blocks.getBlock (i));
		for (auto it = block->beginOp (); it != block->endOp (); ++it) {
			const PcodeOp *op = *it;
			PrintPcodeOpJSON (pj, op->getSeqNum (), op->code (), op->isDead ());
		}
	}
	pj_end (pj);
	if (snapshot) {
		pj_ka (pj, "eliminated_ops");
		for (const auto &[sequence, operation] : snapshot->operations) {
			if (operation.isDead ()) {
				PrintPcodeOpJSON (pj, sequence, operation.opcode, operation.isDead ());
			}
		}
		pj_end (pj);
	}
	pj_end (pj);
	char *json = r_codemeta_print_json (code);
	if (!json) {
		pj_free (pj);
		throw LowlevelError ("Failed to encode decompiled code as JSON");
	}
	// Extend the existing JSON object without changing its code or annotations.
	stream.write (json, strlen (json) - 1);
	stream << ',' << (pj_string (pj) + 1);
	free (json);
	pj_free (pj);
}

static bool PrintStructureJSON(PJ *pj, const FlowBlock &block) {
	// Match BlockCopy::printTree: expose the underlying basic block as a leaf.
	if (block.getType () == FlowBlock::t_copy) {
		return PrintStructureJSON (pj, *block.subBlock (0));
	}
	if (!pj_o (pj)) {
		return false;
	}
	pj_ks (pj, "type", FlowBlock::typeToName (block.getType ()).c_str ());
	pj_ki (pj, "index", block.getIndex ());
	const Address start = block.getStart ();
	const Address stop = block.getStop ();
	if (!start.isInvalid () && !stop.isInvalid ()) {
		pj_ks (pj, "space", start.getSpace ()->getName ().c_str ());
		pj_kn (pj, "start", start.getOffset ());
		pj_kn (pj, "stop", stop.getOffset ());
	}
	pj_k (pj, "children");
	if (!pj_a (pj)) {
		return false;
	}
	if (const auto *graph = dynamic_cast<const BlockGraph *> (&block)) {
		for (const FlowBlock *child : graph->getList ()) {
			if (!PrintStructureJSON (pj, *child)) {
				return false;
			}
		}
	}
	pj_end (pj);
	pj_end (pj);
	return true;
}

static void Decompile(RCore *core, ut64 addr, DecompileMode mode, std::stringstream &out_stream, RCodeMeta **out_code, Harvest *out_harvest = nullptr) {
	RAnalFunction *function = r_anal_get_fcn_in (core->anal, addr, R_ANAL_FCN_TYPE_NULL);
	if (!function) {
		throw LowlevelError ("No function at this offset");
	}
	R2Architecture arch (core, cfg_var_sleighid.GetString (core->config));
	DocumentStorage store = DocumentStorage ();
	arch.max_implied_ref = cfg_var_maximplref.GetInt (core->config);
	arch.readonlypropagate = cfg_var_roprop.GetBool (core->config);
	// ccode (clean C output) disables raw pointer globals so unknowns become named symbols
	arch.setRawPtr (cfg_var_rawptr.GetBool (core->config) && !cfg_var_ccode.GetBool (core->config));
	arch.init (store);

	auto faddr = Address(arch.getDefaultCodeSpace (), function->addr);
	Funcdata *func = arch.symboltab->getGlobalScope ()->findFunction(faddr);
	arch.print->setOutputStream (&out_stream);
	arch.setPrintLanguage ("r2-c-language");
	auto r2c = dynamic_cast<R2PrintC *>(arch.print);
	bool showCasts = cfg_var_casts.GetBool (core->config);
	r2c->setOptionNoCasts (!showCasts);
	if (cfg_var_ccode.GetBool (core->config)) {
		// CCODE-style output: hide implied ZEXT/SEXT extensions and drop the
		// calling convention from prototypes — closer to what Ghidra's toggleCCode
		// emits and closer to plain standard C. Casts stay under the r2ghidra.casts
		// option: forcing them off here would silently drop necessary truncations
		// even when the user explicitly asked for them.
		auto cc = dynamic_cast<PrintC *>(arch.print);
		cc->setHideImpliedExts (true);
		cc->setConvention (false);
	}
	ApplyPrintCConfig (core->config, dynamic_cast<PrintC *>(arch.print));
	if (func == nullptr) {
		throw LowlevelError ("No function in Scope");
	}
	seedGlobalPointerRegister (arch, core, function);
	const bool showDeadcode = cfg_var_deadcode.GetBool (core->config);
	const bool exportDeadcode = showDeadcode && (mode == DecompileMode::JSON || mode == DecompileMode::XML);
	if (showDeadcode && !exportDeadcode) {
		arch.allacts.toggleAction (arch.allacts.getCurrentName (), "deadcode", false);
	}
	arch.getCore()->sleepBegin ();
	auto action = arch.allacts.getCurrent ();

	if (cfg_var_fixups.GetBool (core->config)) {
		PcodeFixupPreprocessor::fixupSharedReturnJumpToRelocs(function, func, core, arch);
	}
	PcodeFixupPreprocessor::fixupNoreturnCallsBeforeData(function, func, core, arch);
	PcodeFixupPreprocessor::fixupResolvedIndirectCalls(function, func, core, arch);
	if (cfg_var_ccode.GetBool (core->config)) {
		PcodeFixupPreprocessor::fixupImportCallDeindirection(function, func, core, arch);
	}
	if (cfg_var_varargs.GetBool (core->config)) {
		PcodeFixupPreprocessor::fixupVariadicFormatCalls(function, func, core, arch);
	}

	PcodeSnapshot snapshot;
	PcodeSnapshot *capture = exportDeadcode ? &snapshot : nullptr;
	int res;
#ifndef DEBUG_EXCEPTIONS
	try {
#endif
		res = PerformWithSnapshot (*action, *func, capture);
		if (capture && res >= 0) {
			// Save normal elimination results before rendering the version that preserves unused code.
			arch.clearAnalysis (func);
			action = arch.allacts.toggleAction (arch.allacts.getCurrentName (), "deadcode", false);
			res = PerformWithSnapshot (*action, *func, nullptr);
		}
#ifndef DEBUG_EXCEPTIONS
	} catch (const LowlevelError &error) {
		arch.getCore()->sleepEndForce ();
		throw error;
	}
#endif
	arch.getCore()->sleepEnd ();
	if (res < 0) {
		R_LOG_WARN ("break");
	}
	if (cfg_var_verbose.GetBool (core->config)) {
		for (const auto &warning : arch.getWarnings()) {
			func->warningHeader("[r2ghidra] " + warning);
		}
	}
	if (out_harvest) {
		HarvestFuncdata (arch, func, *out_harvest);
		return;
	}
	if (mode == DecompileMode::TREE || mode == DecompileMode::TREE_JSON) {
		if (!func->isProcStarted () || func->hasNoStructBlocks ()) {
			throw LowlevelError ("Function not fully decompiled. No structure present.");
		}
		if (mode == DecompileMode::TREE) {
			func->getStructure ().printTree (out_stream, 0);
		} else {
			PJ *pj = pj_new ();
			if (!pj) {
				throw LowlevelError ("Failed to allocate control-flow tree JSON");
			}
			if (!PrintStructureJSON (pj, func->getStructure ())) {
				pj_free (pj);
				throw LowlevelError ("Control-flow tree exceeds JSON depth limit");
			}
			out_stream << pj_string (pj);
			pj_free (pj);
		}
		return;
	}
	switch (mode) {
	case DecompileMode::XML:
	case DecompileMode::DEFAULT:
	case DecompileMode::JSON:
	case DecompileMode::OFFSET:
	case DecompileMode::DISASM:
	case DecompileMode::STATEMENTS:
		arch.print->setMarkup(true);
		break;
	default:
		break;
	}
	if (mode == DecompileMode::XML) {
		out_stream << "<result><function>";
		{
			// Funcdata::findOp excludes INDIRECT operations present in the XML.
			PcodeSnapshot live;
			live.capture (*func);
			live.finish ();
			PcodeXmlEncode enc (out_stream, live);
			func->encode(enc, 0, true, true);
		}
		out_stream << "</function>";
		if (capture) {
			PrintEliminatedXML (out_stream, *capture);
		}
		out_stream << "<code>";
	}
	switch (mode) {
	case DecompileMode::XML:
	case DecompileMode::DEFAULT:
	case DecompileMode::JSON:
	case DecompileMode::OFFSET:
	case DecompileMode::STATEMENTS:
	case DecompileMode::DISASM:
		// XXX: Can docFunction return unindented xml??
		arch.print->docFunction(func);
		if (mode != DecompileMode::XML) {
			*out_code = ParseCodeXML(func, out_stream.str().c_str ());
			if (!*out_code) {
				std::cout << out_stream.str().c_str () << std::endl;
				throw LowlevelError ("Failed to parse XML code from Decompiler");
			}
			if (mode == DecompileMode::JSON) {
				out_stream.str ("");
				PrintCodeJSON (*func, *out_code, out_stream, capture);
			}
		}
		break;
	case DecompileMode::DEBUG_XML:
		{
		XmlEncode enc(out_stream);
		arch.encode(enc);
		}
		break;
	default:
		break;
	}
}

R_API RCodeMeta *r2ghidra_decompile_annotated_code(RCore *core, ut64 addr) {
	DecompilerLock lock(core);
	RCodeMeta *code = nullptr;
#ifndef DEBUG_EXCEPTIONS
	try {
#endif
		std::stringstream out_stream;
		Decompile (core, addr, DecompileMode::DEFAULT, out_stream, &code);
		return code;
#ifndef DEBUG_EXCEPTIONS
	} catch (const LowlevelError &error) {
		std::string s = "Ghidra Decompiler Error: " + error.explain;
 		code = r_codemeta_new (s.c_str ());
		// Push an annotation with: range = full string, type = error
		// For this, we have to modify RCodeMeta to have one more type; for errors
		return code;
	}
#endif
}

static void DecompileCmd (RCore *core, DecompileMode mode) {
	DecompilerLock lock(core);

#ifndef DEBUG_EXCEPTIONS
	try {
#endif
		RCodeMeta *code = nullptr;
		std::stringstream out_stream;
		Harvest harvest;
		Decompile (core, core->addr, mode, out_stream, &code, mode == DecompileMode::WRITE ? &harvest : nullptr);
		switch (mode) {
		case DecompileMode::WRITE:
			{
				RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_NULL);
				if (fcn) {
					WriteHarvest (core, fcn, harvest, cfg_var_write_vars.GetBool (core->config), cfg_var_write_sig.GetBool (core->config));
				}
			}
			break;
		case DecompileMode::DISASM:
			{
#if defined(R2_ABIVERSION) && R2_ABIVERSION >= 40
				RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
				char *s = r_codemeta_print_disasm (code, offsets, core->anal);
				r_cons_print (core->cons, s);
				free (s);
				RVecCodeMetaOffset_free (offsets);
#else
				RVector *offsets = r_codemeta_line_offsets (code);
				char *s = r_codemeta_print_disasm (code, offsets, core->anal);
				r_cons_print (core->cons, s);
				free (s);
				r_vector_free (offsets);
#endif
			}
			break;
		case DecompileMode::OFFSET:
			{
#if defined(R2_ABIVERSION) && R2_ABIVERSION >= 40
				RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
#if R2_VERSION_NUMBER >= 60003
				char *s = r_codemeta_print2 (code, offsets, core->anal);
#else
				char *s = r_codemeta_print (code, offsets);
#endif
				r_cons_print (core->cons, s);
				free (s);
				RVecCodeMetaOffset_free (offsets);
#else
				RVector *offsets = r_codemeta_line_offsets (code);
#if R2_VERSION_NUMBER >= 60003
				char *s = r_codemeta_print2 (code, offsets, core->anal);
#else
				char *s = r_codemeta_print (code, offsets);
#endif
				r_cons_print (core->cons, s);
				free (s);
				r_vector_free (offsets);
#endif
			}
			break;
		case DecompileMode::DEFAULT:
			{
#if R2_VERSION_NUMBER >= 60003
				char *s = r_codemeta_print2 (code, nullptr, core->anal);
#else
				char *s = r_codemeta_print (code, nullptr);
#endif
				r_cons_print (core->cons, s);
				free (s);
			}
			break;
		case DecompileMode::STATEMENTS:
			{
				char *s = r_codemeta_print_comment_cmds (code);
				r_cons_print (core->cons, s);
				free (s);
			}
			break;
		case DecompileMode::TREE:
			r_cons_print (core->cons, out_stream.str ().c_str ());
			break;
		case DecompileMode::TREE_JSON:
		case DecompileMode::JSON:
			r_cons_println (core->cons, out_stream.str ().c_str ());
			break;
		case DecompileMode::XML:
			out_stream << "</code></result>";
			// fallthrough
		default:
			r_cons_printf (core->cons, "%s\n", out_stream.str().c_str ());
			break;
		}
		r_codemeta_free (code);
#ifndef DEBUG_EXCEPTIONS
	} catch (const LowlevelError &error) {
		std::string s = "Ghidra Decompiler Error: " + error.explain;
		if (mode == DecompileMode::JSON || mode == DecompileMode::TREE_JSON) {
			PJ *pj = pj_new ();
			if (pj) {
				pj_o (pj);
				pj_k (pj, "errors");
				pj_a (pj);
				pj_s (pj, s.c_str ());
				pj_end (pj);
				pj_end (pj);
				r_cons_printf (core->cons, "%s\n", pj_string (pj));
				pj_free (pj);
			}
		} else {
			R_LOG_WARN ("%s", s.c_str ());
		}
	}
#endif
}

// see sleighexample.cc
class AssemblyRaw : public AssemblyEmit {
private:
	ostream &out;

public:
	AssemblyRaw(ostream &o): out(o) {}

	void dump(const Address &addr, const string &mnem, const string &body) override {
		addr.printRaw (out);
		out << ": " << mnem << ' ' << body << '\n';
	}
};

class PcodeRawOut : public PcodeEmit {
private:
	const Translate *trans = nullptr;
	ostream &out;

	void print_vardata(ostream &s, VarnodeData &data) {
		AddrSpace *space = data.space;
		if (space->getName() == "register" || space->getName() == "mem") {
			s << space->getTrans()->getRegisterName(data.space, data.offset, data.size);
		} else if (space->getName() == "ram") {
			switch (data.size) {
			case 1: s << "byte_ptr("; break;
			case 2: s << "word_ptr("; break;
			case 4: s << "dword_ptr("; break;
			case 8: s << "qword_ptr("; break;
			}
			space->printRaw(s, data.offset);
			s << ')';
		} else if (space->getName() == "const") {
			static_cast<ConstantSpace *>(space)->printRaw(s, data.offset);
		} else if (space->getName() == "unique") {
			s << '(' << data.space->getName() << ',';
			data.space->printOffset(s, data.offset);
			s << ',' << dec << data.size << ')';
		} else if (space->getName() == "DATA") {
			s << '(' << data.space->getName() << ',';
			data.space->printOffset(s,data.offset);
			s << ',' << dec << data.size << ')';
		} else {
			s << '(' << data.space->getName() << ',';
			data.space->printOffset(s, data.offset);
			s << ',' << dec << data.size << ')';
		}
	}

public:
	PcodeRawOut(const Translate *t, ostream &o): trans(t), out(o) {}

	void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
		out << "    ";
		bool is_store = (opc == CPUI_STORE && isize == 3);
		if (outvar) {
			print_vardata (out,*outvar);
			out << " = ";
		}
		out << get_opname(opc);
		// Possibly check for a code reference or a space reference
		out << ' ';
		int4 print_isize = is_store ? 2 : isize;
		// For indirect case in SleighBuilder::dump(OpTpl *op)'s "vn->isDynamic(*walker)" branch.
		if (print_isize > 1 && vars[0].size == sizeof(AddrSpace *) && vars[0].space->getName() == "const"
				&& (vars[0].offset >> 24) == ((uintb)vars[1].space >> 24) && trans == ((AddrSpace*)vars[0].offset)->getTrans())
		{
			out << ((AddrSpace*)vars[0].offset)->getName();
			out << '[';
			print_vardata (out, vars[1]);
			out << ']';
			for (int4 i = 2; i < print_isize; i++) {
				out << ", ";
				print_vardata (out, vars[i]);
			}
		} else {
			print_vardata (out, vars[0]);
			for (int4 i = 1; i < print_isize; i++) {
				out << ", ";
				print_vardata (out, vars[i]);
			}
		}
		if (is_store) {
			out << " = ";
			print_vardata (out, vars[2]);
		}
		out << '\n';
	}
};

static void Disassemble(RCore *core, ut64 ops) {
	if (!ops) {
		ops = 10; // random default value
	}
	R2Architecture arch (core, cfg_var_sleighid.GetString (core->config));
	DocumentStorage store;
	arch.init (store);

	const Translate *trans = arch.translate;
	std::stringstream out;
	PcodeRawOut emit (arch.translate, out);
	AssemblyRaw assememit (out);

	Address addr (trans->getDefaultCodeSpace(), core->addr);
	for (ut64 i = 0; i < ops; i++) {
		try {
			trans->printAssembly (assememit, addr);
			auto length = trans->oneInstruction (emit, addr);
			addr = addr + length;
		} catch (const BadDataError &error) {
			std::stringstream ss;
			addr.printRaw (ss);
			R_LOG_ERROR ("%s: invalid", ss.str ().c_str ());
			addr = addr + trans->getAlignment();
		}
	}
	r_cons_print (core->cons, out.str ().c_str ());
}

static void SetInitialSleighHome(RConfig *cfg) {
	if (!cfg_var_sleighhome.GetString (cfg).empty()) {
		return;
	}
	try {
		std::string path = SleighAsm::getSleighHome (cfg);
		cfg_var_sleighhome.Set (cfg, path.c_str ());
	} catch (LowlevelError &err) {
		// eprintf ("Cannot find sleigh in the default path\n");
	}
}

static void ListSleighLangs(RCore *core) {
	DecompilerLock lock(core);
	R2Architecture::collectSpecFiles (std::cerr);
	auto langs = R2Architecture::getLanguageDescriptions ();
	if (langs.empty()) {
		R_LOG_ERROR ("No languages available, make sure %s is set correctly!", cfg_var_sleighhome.GetName ());
		return;
	}
	std::vector<std::string> ids;
	std::transform (langs.begin(), langs.end (), std::back_inserter(ids), [](const LanguageDescription &lang) {
		return lang.getId ();
	});
	std::sort (ids.begin (), ids.end ());
	std::for_each (ids.begin (), ids.end (), [core](const std::string &id) {
		r_cons_printf (core->cons, "%s\n", id.c_str ());
	});
}

static void PrintAutoSleighLang(RCore *core) {
	DecompilerLock lock (core);
	try {
		auto id = SleighIdFromCore (core);
		r_cons_printf (core->cons, "%s\n", id.c_str ());
	} catch (LowlevelError &e) {
		R_LOG_WARN ("%s", e.explain.c_str ());
	}
}

static void EnablePlugin(RCore *core) {
	auto id = SleighIdFromCore (core);
	r_config_set (core->config, "r2ghidra.lang", id.c_str ());
	r_config_set (core->config, "asm.cpu", id.c_str ());
	r_config_set (core->config, "asm.arch", "r2ghidra");
	r_config_set (core->config, "anal.arch", "r2ghidra");
}

static void runcmd(RCore *core, const char *input) {
	switch (*input) {
	case 'd': // "pdgd"
		DecompileCmd (core, DecompileMode::DEBUG_XML);
		break;
	case '\0': // "pdg"
		DecompileCmd (core, DecompileMode::DEFAULT);
		break;
	case 'x': // "pdgx"
		DecompileCmd (core, DecompileMode::XML);
		break;
	case 'j': // "pdgj"
		DecompileCmd (core, DecompileMode::JSON);
		break;
	case 't': // "pdgt", "pdgtj"
		if (!input[1]) {
			DecompileCmd (core, DecompileMode::TREE);
		} else if (input[1] == 'j' && !input[2]) {
			DecompileCmd (core, DecompileMode::TREE_JSON);
		} else {
			PrintUsage (core);
		}
		break;
	case 'o': // "pdgo"
		DecompileCmd (core, DecompileMode::OFFSET);
		break;
	case '*': // "pdg*"
		DecompileCmd (core, DecompileMode::STATEMENTS);
		break;
	case 'L': // "pdgL"
	case 's': // "pdgs"
		switch (input[1]) {
		case 's': // "pdgss"
			PrintAutoSleighLang (core);
			break;
		case 'd': // "pdgsd"
			try {
				Disassemble (core, r_num_math (core->num, input + 2));
			} catch (const LowlevelError &error) {
				R_LOG_ERROR ("%s", error.explain.c_str ());
			}
			break;
		default:
			ListSleighLangs (core);
			break;
		}
		break;
	case 'a': // "pdga"
		DecompileCmd (core, DecompileMode::DISASM);
		break;
	case 'w': // "pdgw"
		DecompileCmd (core, DecompileMode::WRITE);
		break;
	case 'p': // "pdgp"
		EnablePlugin (core);
		break;
	default:
		PrintUsage (core);
		break;
	}
}

static void _cmd(RCore *core, const char *input) {
	int timeout = r_config_get_i (core->config, "r2ghidra.timeout");
	if (*input == 'w') {
		// pdgw writes into the r2 DB; a forked child would lose the writes
		runcmd (core, input);
		return;
	}
	if (timeout > 0) {
#if R2__UNIX__ && !defined(__wasi__)
		// TODO: note that first execution is slower than the rest. and forking loses the cache
		int fds[2];
		if (pipe (fds) != 0) {
			R_LOG_ERROR ("Cannot pipe");
			return;
		}
		pid_t pid = r_sys_fork ();
		if (pid < 0) {
			close (fds[0]);
			close (fds[1]);
			R_LOG_ERROR ("Cannot fork");
			return;
		}
		if (pid == 0) {
			close (fds[0]);
			r_cons_reset (core->cons);
			runcmd (core, input);
			size_t size = 0;
			const char *buf = r_cons_get_buffer (core->cons, &size);
			while (size > 0) {
				ssize_t n = write (fds[1], buf, size);
				if (n < 0 && errno == EINTR) {
					continue;
				}
				if (n <= 0) {
					_exit (1);
				}
				buf += n;
				size -= n;
			}
			_exit (0);
		} else {
			struct pollfd pfd = { fds[0], POLLIN, 0 };
			ut64 deadline = r_time_now_mono () + (ut64)timeout * 1000;
			std::string output;
			int wstatus = 0;
			bool complete = false;
			// keeping our copy of the write end open would suppress eof from a crashed child until the timeout expires
			close (fds[1]);
			while (true) {
				ut64 now = r_time_now_mono ();
				int ready = now < deadline? poll (&pfd, 1, (deadline - now + 999) / 1000): 0;
				if (ready < 0 && errno == EINTR) {
					continue;
				}
				if (ready <= 0) {
					if (!ready) {
						eprintf ("Timeout\n");
					} else {
						R_LOG_ERROR ("Cannot poll decompiler output");
					}
					break;
				}
				char buf[4096];
				ssize_t n = read (fds[0], buf, sizeof (buf));
				if (n < 0 && errno == EINTR) {
					continue;
				}
				if (n <= 0) {
					complete = n == 0;
					if (!complete) {
						R_LOG_ERROR ("Cannot read decompiler output");
					}
					break;
				}
				output.append (buf, n);
			}
			if (!complete) {
				kill (pid, SIGKILL);
			}
			close (fds[0]);
			pid_t waited;
			do {
				waited = waitpid (pid, &wstatus, 0);
			} while (waited == -1 && errno == EINTR);
			if (complete && waited == pid && WIFEXITED (wstatus) && WEXITSTATUS (wstatus) == 0) {
				// Apply filters and redirections in the parent, just like a non-worker command.
				r_cons_write (core->cons, output.data (), output.size ());
			} else if (complete) {
				R_LOG_ERROR ("Decompiler process died unexpectedly");
			}
		}
#else
		R_LOG_WARN ("r2ghidra.timeout is not supported outside UNIX systems.");
		runcmd (core, input);
#endif
	} else {
		runcmd (core, input);
	}
}

extern "C" bool r2ghidra_core_cmd(RCorePluginSession *cps, const char *input) {
	RCore *core = cps->core;
	if (!strcmp (input, "pd:?")) {
#if R_LIB_ABIVERSION >= 125
		r_cons_cmd_help_match (core->cons, r2ghidra_help, "pd:g", 0, false);
#else
		r_core_cmd_help_match (core, r2ghidra_help, (char*)"pd:g");
#endif
		return false;
	}
	if (r_str_startswith (input, "pd:g")) {
		_cmd (core, input + strlen ("pd:g"));
		return true;
	}
	// TODO: deprecate at some point
	if (r_str_startswith (input, "pdg")) {
		_cmd (core, input + strlen ("pdg"));
		return true;
	}
	return false;
}

bool ConfigCompiler(void *user, void *data) {
	RCore *core = (RCore *) user;
	std::lock_guard<R2GMutex> lock(decompiler_mutex);
	auto node = reinterpret_cast<RConfigNode *>(data);
	if (!strcmp (node->value, "?")) {
		auto c = findGhidraCompiler (core, node->value);
		// eprintf ("list compilers%c", 10);
		return false;
	} else {
		auto c = findGhidraCompiler (core, node->value);
		free (node->value);
		node->value = strdup (c.c_str());
		// eprintf ("%s%c", c.c_str(), 10);
		// print c.c_str()
	}
	return true;
}

bool SleighHomeConfig(void */* user */, void *data) {
	std::lock_guard<R2GMutex> lock(decompiler_mutex);
	RConfigNode *node = reinterpret_cast<RConfigNode *>(data);
	SleighArchitecture::shutdown ();
	SleighArchitecture::specpaths = FileManage ();
	if (R_STR_ISNOTEMPTY (node->value)) {
		SleighArchitecture::scanForSleighDirectories (node->value);
	}
	return true;
}

extern "C" RArchPlugin r_arch_plugin_ghidra;

extern "C" bool r2ghidra_core_init(RCorePluginSession *cps) {
	std::lock_guard<R2GMutex> lock(decompiler_mutex);
	startDecompilerLibrary (nullptr);
	RCore *core = reinterpret_cast<RCore *>(cps->core);
	r_arch_plugin_add (core->anal->arch, &r_arch_plugin_ghidra);
	RConfig *cfg = core->config;
	r_config_lock (cfg, false);
	for (const auto var : ConfigVar::GetAll ()) {
		RConfigNode *node = var->GetCallback()
			? r_config_set_cb (cfg, var->GetName (), var->GetDefault (), var->GetCallback ())
			: r_config_set (cfg, var->GetName (), var->GetDefault ());
		r_config_node_desc (node, var->GetDesc ());
	}
	r_config_lock (cfg, true);
	SetInitialSleighHome (cfg);
	return true;
}

extern "C" bool r2ghidra_core_fini(RCorePluginSession *cps) {
	std::lock_guard<R2GMutex> lock (decompiler_mutex);
	shutdownDecompilerLibrary ();
	return true;
}
