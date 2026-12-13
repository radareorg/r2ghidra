// SPDX-FileCopyrightText: 2019-2022 pancake
// SPDX-License-Identifier: LGPL-3.0-only

#include "CodeXMLParse.h"

#ifdef LoadImage
#undef LoadImage
#endif

#include <funcdata.hh>
#include <r_util.h>
#include "r_util/r_xml.h"

#if R2_VERSION_NUMBER < 60104
#error r2ghidra requires radare2 >= 6.1.4 for the rxml API
#endif
#include <algorithm>
#include <sstream>
#include <string>
#include <string_view>

using namespace ghidra;

struct ParseCodeXMLContext {
	ghidra::Funcdata *func;
	std::map<uintm, PcodeOp *> ops;
	std::map<ut64, RCodeMetaItem> operands;
	CodeOffsets offsets;
	ut64 lineAddress = UT64_MAX;
	size_t lineStart = 0;
	std::map<ut64, Varnode *> varnodes;
	std::map<ut64, Symbol *> symbols;

	ParseCodeXMLContext(ghidra::Funcdata *func, CodeOffsets offsets) : func (func), offsets (offsets) {
		for (auto it = func->beginOpAlive (); it != func->endOpAlive (); ++it) {
			ops[(*it)->getSeqNum ().getTime ()] = *it;
		}
		for (auto it = func->beginLoc (); it != func->endLoc (); it++) {
			varnodes[(*it)->getCreateIndex ()] = *it;
		}

		ScopeLocal *mapLocal = func->getScopeLocal ();
		MapIterator iter = mapLocal->begin ();
		MapIterator enditer = mapLocal->end ();
		for (; iter != enditer; iter++) {
			const SymbolEntry *entry = *iter;
			Symbol *sym = entry->getSymbol();
			symbols[sym->getId ()] = sym;
		}
	}

	PcodeOp *operation(RXmlNode *node) const {
		ut64 ref = rxml_dom_attr_ullong (node, "opref", UT64_MAX);
		if (ref == UT64_MAX || (uintm)ref != ref) {
			return nullptr;
		}
		auto it = ops.find ((uintm)ref);
		return it == ops.end ()? nullptr: it->second;
	}
};

static RCodeMetaItem OffsetAnnotation(ut64 offset) {
	RCodeMetaItem item = {};
	item.type = R_CODEMETA_TYPE_OFFSET;
	item.offset.offset = offset;
	return item;
}

static void AnnotateFunctionName(RXmlNode *node, Funcdata *func, PcodeOp *op, std::vector<RCodeMetaItem> &out) {
	RCodeMetaItem item = {};
	item.type = R_CODEMETA_TYPE_FUNCTION_NAME;
	if (op) {
		if (FuncCallSpecs *call = func->getCallSpecs (op)) {
			item.reference.name = strdup (call->getName ().c_str ());
			item.reference.offset = call->getEntryAddress ().getOffset ();
			out.push_back (item);
		}
	} else if (!rxml_dom_get_attribute (node, "opref")) {
		const char *name = rxml_dom_child_value (node);
		if (name && func->getName () == name) {
			item.reference.name = strdup (name);
			item.reference.offset = func->getAddress ().getOffset ();
			out.push_back (item);
			out.push_back (OffsetAnnotation (item.reference.offset));
		}
	}
}

/**
 * Translate Ghidra's color annotations, which are essentially
 * loose token classes of the high level decompiled source code.
 **/
static void AnnotateColor(RXmlNode *node, std::vector<RCodeMetaItem> *out) {
	int color = rxml_dom_attr_int(node, "color", -1);
	if (color < 0) {
		return;
	}
	RSyntaxHighlightType type;
	switch (color) {
	case Emit::syntax_highlight::keyword_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD;
		break;
	case Emit::syntax_highlight::comment_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_COMMENT;
		break;
	case Emit::syntax_highlight::type_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE;
		break;
	case Emit::syntax_highlight::funcname_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME;
		break;
	case Emit::syntax_highlight::var_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE;
		break;
	case Emit::syntax_highlight::const_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE;
		break;
	case Emit::syntax_highlight::param_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER;
		break;
	case Emit::syntax_highlight::global_color:
		type = R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE;
		break;
	case Emit::syntax_highlight::no_color:
	case Emit::syntax_highlight::error_color:
	case Emit::syntax_highlight::special_color:
	default:
		return;
	}
	RCodeMetaItem annotation = {};
	annotation.type = R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT;
	annotation.syntax_highlight.type = type;
	out->push_back (annotation);
}

void AnnotateGlobalVariable(Varnode *varnode, std::vector<RCodeMetaItem> *out) {
	RCodeMetaItem annotation = {};
	annotation.type = R_CODEMETA_TYPE_GLOBAL_VARIABLE;
	annotation.reference.offset = varnode->getOffset();
	out->push_back(annotation);
}

void AnnotateConstantVariable(Varnode *varnode, std::vector<RCodeMetaItem> *out) {
	RCodeMetaItem annotation = {};
	annotation.type = R_CODEMETA_TYPE_CONSTANT_VARIABLE;
	annotation.reference.offset = varnode->getOffset ();
	out->push_back (annotation);
}

// Annotates local variables and function parameters
void AnnotateLocalVariable(Symbol *symbol, std::vector<RCodeMetaItem> *out) {
	if (symbol == nullptr) {
		return;
	}
	RCodeMetaItem annotation = {};
	annotation.variable.name = strdup (symbol->getName().c_str ());
	annotation.type = (symbol->getCategory () == 0)
		? R_CODEMETA_TYPE_FUNCTION_PARAMETER
		: R_CODEMETA_TYPE_LOCAL_VARIABLE;
	out->push_back (annotation);
}

static void AnnotateVariable(RXmlNode *node, ParseCodeXMLContext *ctx, std::vector<RCodeMetaItem> *out) {
	ut64 varref = rxml_dom_attr_ullong (node, "varref", UT64_MAX);
	if (varref == UT64_MAX) {
		RXmlNode *parent = rxml_dom_parent (node);
		const char *name = rxml_dom_name (parent);
		if (name && !strcmp (name, "vardecl")) {
			auto it = ctx->symbols.find (rxml_dom_attr_ullong (parent, "symref", UT64_MAX));
			if (it != ctx->symbols.end ()) {
				AnnotateLocalVariable (it->second, out);
			}
		}
		return;
	}
	auto varrefnode = ctx->varnodes.find(varref);
	if (varrefnode == ctx->varnodes.end()) {
		return;
	}
	Varnode *varnode = varrefnode->second;
	HighVariable *high;
	try {
		high = varnode->getHigh();
	} catch (const LowlevelError &e) {
		return;
	}
	if (high->isPersist() && high->isAddrTied()) {
		AnnotateGlobalVariable(varnode, out);
	} else if (high->isConstant() && high->getType()->getMetatype() == TYPE_PTR) {
		AnnotateConstantVariable(varnode, out);
	} else if (!high->isPersist()) {
		AnnotateLocalVariable(high->getSymbol(), out);
	}
}

static void FinishLine(ParseCodeXMLContext *ctx, RCodeMeta *code, size_t end) {
	if (ctx->lineAddress != UT64_MAX && ctx->lineStart < end) {
		RCodeMetaItem item = OffsetAnnotation (ctx->lineAddress);
		item.start = ctx->lineStart;
		item.end = end;
		r_codemeta_add_item (code, &item);
	}
	ctx->lineAddress = UT64_MAX;
	ctx->lineStart = end + 1;
}

static void ParseNode(RXmlNode *node, ParseCodeXMLContext *ctx, std::ostream &stream, RCodeMeta *code) {
	if (rxml_dom_is_text (node)) {
		char *text = node->text;
		if (text && *text) {
			if (text[1]) {
				r_str_trim (text);
			}
			stream << text;
		}
		return;
	}

	const char *tag = rxml_dom_name (node);
	if (!tag) {
		return;
	}
	const std::string_view name (tag);
	if (name == "break") {
		if (ctx->offsets == CodeOffsets::Lines) {
			FinishLine (ctx, code, stream.tellp ());
		}
		stream << "\n" << std::string (rxml_dom_attr_int (node, "indent", 0), ' ');
		return;
	}
	PcodeOp *op = ctx->operation (node);
	if (op && ctx->offsets == CodeOffsets::Lines) {
		// Start highlighting a line as soon as its first instruction executes.
		ctx->lineAddress = std::min<ut64> (ctx->lineAddress, op->getAddr ().getOffset ());
	}
	const size_t start = stream.tellp ();
	for (RXmlNode *child = rxml_dom_first_child (node); child; child = rxml_dom_next_sibling (child)) {
		ParseNode (child, ctx, stream, code);
	}
	const size_t end = stream.tellp ();
	std::vector<RCodeMetaItem> annotations;
	if (op && ctx->offsets != CodeOffsets::Lines) {
		ut64 addr = op->getAddr ().getOffset ();
		RCodeMetaItem item = OffsetAnnotation (addr);
		if (name == "statement" || name == "op") {
			annotations.push_back (item);
			if (ctx->offsets == CodeOffsets::Tokens) {
				ctx->operands[addr] = {};
			}
		} else if (ctx->offsets == CodeOffsets::Tokens) {
			// Keep an operand range only if no statement or operator maps this address.
			item.start = start;
			item.end = end;
			ctx->operands.try_emplace (addr, item);
		}
	}
	if (name == "variable") {
		AnnotateVariable (node, ctx, &annotations);
	} else if (name == "funcname") {
		AnnotateFunctionName (node, ctx->func, op, annotations);
	} else if (name == "comment") {
		ut64 off = rxml_dom_attr_ullong (node, "off", UT64_MAX);
		if (off != UT64_MAX) {
			annotations.push_back (OffsetAnnotation (off));
		}
	}
	if (name == "op" || name == "variable" || name == "funcname"
			|| name == "comment" || name == "type" || name == "syntax") {
		AnnotateColor (node, &annotations);
	}
	for (auto &annotation : annotations) {
		annotation.start = start;
		annotation.end = end;
		r_codemeta_add_item (code, &annotation);
		r_codemeta_item_fini (&annotation);
	}
}

RCodeMeta *ParseCodeXML(ghidra::Funcdata *func, const char *xml, CodeOffsets offsets) {
	RXmlNode *doc = rxml_dom_parse(xml);
	if (!doc) {
		return nullptr;
	}
	std::stringstream ss;
	RCodeMeta *code = r_codemeta_new("");
	if (!code) {
		rxml_dom_free(doc);
		return nullptr;
	}
	ParseCodeXMLContext ctx (func, offsets);
	ParseNode (rxml_dom_first_child(doc), &ctx, ss, code);
	rxml_dom_free(doc);
	if (offsets == CodeOffsets::Lines) {
		FinishLine (&ctx, code, ss.tellp ());
	}
	for (auto &[addr, item] : ctx.operands) {
		if (item.start < item.end) {
			r_codemeta_add_item (code, &item);
		}
	}
	free (code->code);
	code->code = strdup (ss.str ().c_str ());
	return code;
}

R_API RCodeMeta *ParseCodeXML(ghidra::Funcdata *func, const char *xml) {
	return ParseCodeXML (func, xml, CodeOffsets::Tokens);
}
