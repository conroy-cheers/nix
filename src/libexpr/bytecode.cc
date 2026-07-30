#include "nix/expr/bytecode.hh"

#include "nix/expr/eval-inline.hh"
#include "nix/expr/eval.hh"
#include "nix/util/file-system.hh"
#include "nix/util/hash.hh"
#include "nix/util/users.hh"

#include <boost/unordered/unordered_flat_map.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstring>
#include <filesystem>

namespace nix {

namespace {

bool isJitCandidate(BytecodeProgram::Op op)
{
    using Op = BytecodeProgram::Op;
    return op == Op::If || op == Op::Not || op == Op::And || op == Op::Or || op == Op::Implies;
}

class BytecodeExpr final : public Expr
{
    BytecodeProgram & program;
    BytecodeProgram::Entry entry;
    Expr & source;

public:
    BytecodeExpr(BytecodeProgram & program, BytecodeProgram::Entry entry, Expr & source)
        : program(program)
        , entry(entry)
        , source(source)
    {
    }

    void show(const SymbolTable & symbols, std::ostream & str) const override
    {
        source.show(symbols, str);
    }

    void bindVars(EvalState &, const std::shared_ptr<const StaticEnv> &) override
    {
        /* The source tree was bound before it was compiled. */
    }

    void eval(EvalState & state, Env & env, Value & value) override
    {
        if (state.bytecodeInstrumentationActive())
            source.eval(state, env, value);
        else
            program.eval(state, env, entry, value);
    }

    Value * maybeThunk(EvalState & state, Env & env) override
    {
        return Expr::maybeThunk(state, env);
    }

    void evalForUpdate(EvalState & state, Env & env, UpdateQueue & q, std::string_view errorCtx) override
    {
        if (state.bytecodeInstrumentationActive())
            source.evalForUpdate(state, env, q, errorCtx);
        else
            program.evalForUpdate(state, env, entry, q, errorCtx);
    }

    void setName(Symbol name) override
    {
        source.setName(name);
    }

    void setDocComment(DocComment docComment) override
    {
        source.setDocComment(docComment);
    }

    PosIdx getPos() const override
    {
        return source.getPos();
    }

    bool isTrivialExpr() const override
    {
        return source.isTrivialExpr();
    }

    bool isDirectAttrSet() const override
    {
        return source.isDirectAttrSet();
    }
};

} // namespace

class BytecodeCompiler
{
    EvalState & state;
    BytecodeProgram & program;
    boost::unordered_flat_map<Expr *, BytecodeProgram::Entry> compiled;

    BytecodeProgram::Entry add(Expr * source, BytecodeProgram::Op op, std::vector<BytecodeProgram::Entry> operands = {})
    {
        auto entry = static_cast<BytecodeProgram::Entry>(program.instructions.size());
        auto delegateMaybeThunk = op == BytecodeProgram::Op::Constant || op == BytecodeProgram::Op::Variable
                                  || (op == BytecodeProgram::Op::List && operands.empty());
        program.instructions.push_back({.op = op, .source = source, .operands = std::move(operands)});
        auto needsWrapper = !delegateMaybeThunk && (!state.bytecodeJit || isJitCandidate(op));
        Expr * wrapper = needsWrapper ? state.mem.exprs.add<BytecodeExpr>(program, entry, *source) : source;
        program.entries.push_back(wrapper);
        compiled.emplace(source, entry);
        return entry;
    }

    Expr * rewrite(Expr *& expr)
    {
        auto entry = compile(expr);
        expr = program.entries[entry];
        return expr;
    }

    void rewriteAttrs(ExprAttrs & attrs)
    {
        for (auto & [_, attr] : *attrs.attrs)
            rewrite(attr.e);
        for (auto & attr : *attrs.dynamicAttrs) {
            rewrite(attr.nameExpr);
            rewrite(attr.valueExpr);
        }
        if (attrs.inheritFromExprs)
            for (auto & expr : *attrs.inheritFromExprs)
                rewrite(expr);
    }

public:
    BytecodeCompiler(EvalState & state, BytecodeProgram & program)
        : state(state)
        , program(program)
    {
    }

    BytecodeProgram::Entry compile(Expr * expr)
    {
        if (auto i = compiled.find(expr); i != compiled.end())
            return i->second;

        using Op = BytecodeProgram::Op;

        if (dynamic_cast<ExprInt *>(expr) || dynamic_cast<ExprFloat *>(expr) || dynamic_cast<ExprString *>(expr)
            || dynamic_cast<ExprPath *>(expr))
            return add(expr, Op::Constant);

        if (dynamic_cast<ExprVar *>(expr))
            return add(expr, Op::Variable);

        if (auto lambda = dynamic_cast<ExprLambda *>(expr)) {
            auto entry = add(expr, Op::Lambda);
            rewrite(lambda->body);
            if (auto formals = lambda->getFormals())
                for (auto & formal : formals->formals)
                    if (formal.def)
                        rewrite(formal.def);
            return entry;
        }

        if (auto list = dynamic_cast<ExprList *>(expr)) {
            std::vector<BytecodeProgram::Entry> operands;
            operands.reserve(list->elems.size());
            for (auto & elem : list->elems) {
                operands.push_back(compile(elem));
                elem = program.entries[operands.back()];
            }
            return add(expr, Op::List, std::move(operands));
        }

        if (auto let = dynamic_cast<ExprLet *>(expr)) {
            rewriteAttrs(*let->attrs);
            auto body = compile(let->body);
            let->body = program.entries[body];
            return add(expr, Op::Let, {body});
        }

        if (auto with = dynamic_cast<ExprWith *>(expr)) {
            auto attrs = compile(with->attrs);
            auto body = compile(with->body);
            with->attrs = program.entries[attrs];
            with->body = program.entries[body];
            return add(expr, Op::With, {attrs, body});
        }

        if (auto if_ = dynamic_cast<ExprIf *>(expr)) {
            auto cond = compile(if_->cond);
            auto then = compile(if_->then);
            auto else_ = compile(if_->else_);
            if_->cond = program.entries[cond];
            if_->then = program.entries[then];
            if_->else_ = program.entries[else_];
            return add(expr, Op::If, {cond, then, else_});
        }

        if (auto call = dynamic_cast<ExprCall *>(expr)) {
            std::vector<BytecodeProgram::Entry> operands;
            operands.reserve(call->args->size() + 1);
            operands.push_back(compile(call->fun));
            call->fun = program.entries[operands.back()];
            for (auto & arg : *call->args) {
                operands.push_back(compile(arg));
                arg = program.entries[operands.back()];
            }
            return add(expr, Op::Call, std::move(operands));
        }

        if (auto not_ = dynamic_cast<ExprOpNot *>(expr)) {
            auto operand = compile(not_->e);
            not_->e = program.entries[operand];
            return add(expr, Op::Not, {operand});
        }

#define COMPILE_BINARY(TYPE, OPCODE)                 \
    if (auto binary = dynamic_cast<TYPE *>(expr)) {  \
        auto left = compile(binary->e1);             \
        auto right = compile(binary->e2);            \
        binary->e1 = program.entries[left];          \
        binary->e2 = program.entries[right];         \
        return add(expr, Op::OPCODE, {left, right}); \
    }

        COMPILE_BINARY(ExprOpEq, Equal)
        COMPILE_BINARY(ExprOpNEq, NotEqual)
        COMPILE_BINARY(ExprOpAnd, And)
        COMPILE_BINARY(ExprOpOr, Or)
        COMPILE_BINARY(ExprOpImpl, Implies)
        COMPILE_BINARY(ExprOpConcatLists, ConcatLists)

#undef COMPILE_BINARY

        if (auto concat = dynamic_cast<ExprConcatStrings *>(expr)) {
            std::vector<BytecodeProgram::Entry> operands;
            operands.reserve(concat->es.size());
            for (auto & [_, part] : concat->es) {
                operands.push_back(compile(part));
                part = program.entries[operands.back()];
            }
            return add(expr, Op::ConcatStrings, std::move(operands));
        }

        if (dynamic_cast<ExprPos *>(expr))
            return add(expr, Op::Position);

        /* Rewrite descendants even when this instruction still uses the
         * interpreter helper. This makes fallback nodes useful islands around
         * compiled strict and lazy subexpressions. */
        if (auto attrs = dynamic_cast<ExprAttrs *>(expr)) {
            rewriteAttrs(*attrs);
        } else if (auto select = dynamic_cast<ExprSelect *>(expr)) {
            rewrite(select->e);
            if (select->def)
                rewrite(select->def);
            for (auto & attr : std::span<AttrName>{select->attrPathStart, select->nAttrPath})
                if (!attr.symbol)
                    rewrite(attr.expr);
        } else if (auto has = dynamic_cast<ExprOpHasAttr *>(expr)) {
            rewrite(has->e);
            for (auto & attr : has->attrPath)
                if (!attr.symbol)
                    rewrite(attr.expr);
        } else if (auto assert_ = dynamic_cast<ExprAssert *>(expr)) {
            /* ExprAssert performs a dynamic_cast on an equality condition to
             * produce its detailed mismatch diagnostic. Keep the condition's
             * concrete root node while compiling its descendants. */
            compile(assert_->cond);
            rewrite(assert_->body);
        } else if (auto update = dynamic_cast<ExprOpUpdate *>(expr)) {
            rewrite(update->e1);
            rewrite(update->e2);
        }

        return add(expr, Op::Fallback);
    }
};

Expr * BytecodeProgram::compile(EvalState & state, Expr * root)
{
    BytecodeCompiler compiler(state, *this);
    return entries[compiler.compile(root)];
}

void BytecodeProgram::reserve(size_t count)
{
    instructions.reserve(count);
    entries.reserve(count);
}

namespace {

template<typename T>
void appendInteger(std::string & result, T value)
{
    static_assert(std::is_unsigned_v<T>);
    for (size_t i = 0; i < sizeof(T); ++i)
        result.push_back(static_cast<char>((value >> (i * 8)) & 0xff));
}

template<typename T>
std::optional<T> readInteger(std::string_view & input)
{
    static_assert(std::is_unsigned_v<T>);
    if (input.size() < sizeof(T))
        return std::nullopt;
    T result = 0;
    for (size_t i = 0; i < sizeof(T); ++i)
        result |= static_cast<T>(static_cast<unsigned char>(input[i])) << (i * 8);
    input.remove_prefix(sizeof(T));
    return result;
}

constexpr std::string_view bytecodeMagic{"NIXBC\0\1", 7};

std::optional<size_t> cachedInstructionCount(std::string_view artifact)
{
    if (!artifact.starts_with(bytecodeMagic))
        return std::nullopt;
    artifact.remove_prefix(bytecodeMagic.size());
    auto count = readInteger<uint64_t>(artifact);
    if (!count || *count > std::numeric_limits<BytecodeProgram::Entry>::max() || *count > artifact.size() / 5)
        return std::nullopt;
    return static_cast<size_t>(*count);
}

std::filesystem::path bytecodeCachePath(std::string_view source)
{
    auto key = hashString(HashAlgorithm::SHA256, source).to_string(HashFormat::Base16, false);
    return getCacheDir() / "eval-compiler-v1" / (key + ".bc");
}

void pruneBytecodeCache(const std::filesystem::path & cacheDir, uint64_t maximumSize) noexcept
{
    try {
        struct CacheFile
        {
            std::filesystem::path path;
            uint64_t size;
            std::filesystem::file_time_type modified;
        };

        std::vector<CacheFile> files;
        uint64_t total = 0;
        for (const auto & entry : std::filesystem::directory_iterator(cacheDir)) {
            if (!entry.is_regular_file() || entry.path().extension() != ".bc")
                continue;
            auto size = entry.file_size();
            total += size;
            files.push_back({entry.path(), size, entry.last_write_time()});
        }
        if (total <= maximumSize)
            return;
        std::ranges::sort(files, {}, &CacheFile::modified);
        for (auto & file : files) {
            std::filesystem::remove(file.path);
            total -= std::min(total, file.size);
            if (total <= maximumSize)
                break;
        }
    } catch (...) {
    }
}

} // namespace

std::string BytecodeProgram::serialize() const
{
    std::string result(bytecodeMagic);
    appendInteger<uint64_t>(result, instructions.size());
    for (auto & instruction : instructions) {
        appendInteger<uint8_t>(result, static_cast<uint8_t>(instruction.op));
        appendInteger<uint32_t>(result, instruction.operands.size());
        for (auto operand : instruction.operands)
            appendInteger<uint32_t>(result, operand);
    }
    return result;
}

void BytecodeProgram::eval(EvalState & state, Env & env, Entry entry, Value & value)
{
    if (state.bytecodeStatisticsEnabled)
        ++state.bytecodeStatistics.evaluations;
    assert(entry < instructions.size());
    auto & ins = instructions[entry];
    if (ins.nativeEntry) {
        if (state.bytecodeStatisticsEnabled)
            ++state.bytecodeStatistics.nativeEvaluations;
        ins.nativeEntry(&state, &env, &value, this);
        return;
    }

    if (state.bytecodeJit) {
        if (++ins.executions == 32) {
            ++state.bytecodeStatistics.jitAttempts;
            try {
                ins.nativeEntry = state.bytecodeJit->compile(*this, entry);
            } catch (...) {
                if (!state.settings.evalCompilerFallback)
                    throw;
            }
            if (!ins.nativeEntry && !state.settings.evalCompilerFallback)
                throw Error("LLVM evaluator JIT does not support bytecode opcode %d", static_cast<unsigned>(ins.op));
            if (ins.nativeEntry) {
                ++state.bytecodeStatistics.jitCompilations;
                if (state.bytecodeStatisticsEnabled)
                    ++state.bytecodeStatistics.nativeEvaluations;
                ins.nativeEntry(&state, &env, &value, this);
                return;
            }
        }
        ins.source->eval(state, env, value);
        return;
    }

    evalInterpreted(state, env, entry, value);
}

void BytecodeProgram::evalInterpreted(EvalState & state, Env & env, Entry entry, Value & value)
{
    auto & ins = instruction(entry);

    switch (ins.op) {
    case Op::Constant:
    case Op::Variable:
        ins.source->eval(state, env, value);
        return;

    case Op::Lambda:
        value.mkLambda(&env, static_cast<ExprLambda *>(ins.source));
        return;

    case Op::List: {
        auto list = state.buildList(ins.operands.size());
        for (const auto & [index, element] : enumerate(list))
            element = expression(ins.operands[index]).maybeThunk(state, env);
        value.mkList(list);
        return;
    }

    case Op::Let: {
        auto & let = *static_cast<ExprLet *>(ins.source);
        Env & inner(state.mem.allocEnv(let.attrs->attrs->size()));
        inner.up = &env;
        Env * inheritEnv = let.attrs->inheritFromExprs ? let.attrs->buildInheritFromEnv(state, inner) : nullptr;
        Displacement displacement = 0;
        for (auto & [_, attr] : *let.attrs->attrs)
            inner.values[displacement++] = attr.e->maybeThunk(state, *attr.chooseByKind(&inner, &env, inheritEnv));
        eval(state, inner, ins.operands[0], value);
        return;
    }

    case Op::With: {
        Env & inner(state.mem.allocEnv(1));
        inner.up = &env;
        inner.values[0] = expression(ins.operands[0]).maybeThunk(state, env);
        eval(state, inner, ins.operands[1], value);
        return;
    }

    case Op::If: {
        auto branch = evalBool(state, env, ins.operands[0], entry, "while evaluating a branch condition")
                          ? ins.operands[1]
                          : ins.operands[2];
        eval(state, env, branch, value);
        return;
    }

    case Op::Call: {
        auto & source = *static_cast<ExprCall *>(ins.source);
        Value fun;
        eval(state, env, ins.operands[0], fun);
        SmallValueVector<4> args(ins.operands.size() - 1);
        for (size_t i = 1; i < ins.operands.size(); ++i)
            args[i - 1] = expression(ins.operands[i]).maybeThunk(state, env);
        state.callFunction(fun, args, value, source.pos);
        return;
    }

    case Op::Not: {
        value.mkBool(!evalBool(state, env, ins.operands[0], entry, "in the argument of the not operator"));
        return;
    }

    case Op::Equal:
    case Op::NotEqual: {
        Value left;
        Value right;
        eval(state, env, ins.operands[0], left);
        eval(state, env, ins.operands[1], right);
        auto pos = ins.source->getPos();
        bool equal = state.eqValues(
            left,
            right,
            pos,
            ins.op == Op::Equal ? "while testing two values for equality" : "while testing two values for inequality");
        value.mkBool(ins.op == Op::Equal ? equal : !equal);
        return;
    }

    case Op::And:
    case Op::Or:
    case Op::Implies: {
        auto leftContext = ins.op == Op::And  ? "in the left operand of the AND (&&) operator"
                           : ins.op == Op::Or ? "in the left operand of the OR (||) operator"
                                              : "in the left operand of the IMPL (->) operator";
        bool left = evalBool(state, env, ins.operands[0], entry, leftContext);
        bool result;
        if ((ins.op == Op::And && !left) || (ins.op == Op::Or && left) || (ins.op == Op::Implies && !left)) {
            result = ins.op != Op::And;
        } else {
            auto rightContext = ins.op == Op::And  ? "in the right operand of the AND (&&) operator"
                                : ins.op == Op::Or ? "in the right operand of the OR (||) operator"
                                                   : "in the right operand of the IMPL (->) operator";
            result = evalBool(state, env, ins.operands[1], entry, rightContext);
        }
        value.mkBool(result);
        return;
    }

    case Op::ConcatLists: {
        Value left;
        Value right;
        eval(state, env, ins.operands[0], left);
        eval(state, env, ins.operands[1], right);
        Value * lists[] = {&left, &right};
        state.concatLists(value, lists, ins.source->getPos(), "while evaluating one of the elements to concatenate");
        return;
    }

    case Op::ConcatStrings: {
        auto & source = *static_cast<ExprConcatStrings *>(ins.source);
        NixStringContext context;
        std::vector<BackedStringView> strings;
        size_t stringSize = 0;
        NixInt integer{0};
        NixFloat floating = 0;
        bool first = !source.forceString;
        ValueType firstType = nString;
        SmallTemporaryValueVector<conservativeStackReservation> values(ins.operands.size());

        for (size_t index = 0; index < ins.operands.size(); ++index) {
            auto partPos = source.es[index].first;
            Value & partValue = values[index];
            eval(state, env, ins.operands[index], partValue);

            if (first)
                firstType = partValue.type();

            if (firstType == nInt) {
                if (partValue.type() == nInt) {
                    auto sum = integer + partValue.integer();
                    if (auto checked = sum.valueChecked())
                        integer = NixInt(*checked);
                    else
                        state.error<EvalError>("integer overflow in adding %1% + %2%", integer, partValue.integer())
                            .atPos(partPos)
                            .debugThrow();
                } else if (partValue.type() == nFloat) {
                    firstType = nFloat;
                    floating = integer.value;
                    floating += partValue.fpoint();
                } else
                    state.error<EvalError>("cannot add %1% to an integer", showType(partValue))
                        .atPos(partPos)
                        .withFrame(env, source)
                        .debugThrow();
            } else if (firstType == nFloat) {
                if (partValue.type() == nInt)
                    floating += partValue.integer().value;
                else if (partValue.type() == nFloat)
                    floating += partValue.fpoint();
                else
                    state.error<EvalError>("cannot add %1% to a float", showType(partValue))
                        .atPos(partPos)
                        .withFrame(env, source)
                        .debugThrow();
            } else {
                if (strings.empty())
                    strings.reserve(ins.operands.size());
                auto part = state.coerceToString(
                    partPos,
                    partValue,
                    context,
                    "while evaluating a path segment",
                    false,
                    firstType == nString,
                    !first);
                stringSize += part->size();
                strings.emplace_back(std::move(part));
            }
            first = false;
        }

        if (firstType == nInt) {
            value.mkInt(integer);
        } else if (firstType == nFloat) {
            value.mkFloat(floating);
        } else if (firstType == nPath) {
            if (!context.empty())
                state.error<EvalError>("a string that refers to a store path cannot be appended to a path")
                    .atPos(source.pos)
                    .withFrame(env, source)
                    .debugThrow();
            std::string result;
            result.reserve(stringSize);
            for (const auto & part : strings)
                result += *part;
            value.mkPath(state.rootPath(CanonPath(result)), state.mem);
        } else {
            auto & result = StringData::alloc(state.mem, stringSize);
            auto * destination = result.data();
            for (const auto & part : strings) {
                std::memcpy(destination, part->data(), part->size());
                destination += part->size();
            }
            *destination = '\0';
            value.mkStringMove(result, context, state.mem);
        }
        return;
    }

    case Op::Position:
        state.mkPos(value, ins.source->getPos());
        return;

    case Op::Fallback:
        ins.source->eval(state, env, value);
        return;
    }

    unreachable();
}

bool BytecodeProgram::evalBool(EvalState & state, Env & env, Entry operand, Entry source, std::string_view errorContext)
{
    return state.evalBoolCompiled(env, &expression(operand), instruction(source).source->getPos(), errorContext);
}

void BytecodeProgram::evalForUpdate(
    EvalState & state, Env & env, Entry entry, UpdateQueue & q, std::string_view errorCtx)
{
    instruction(entry).source->evalForUpdate(state, env, q, errorCtx);
}

Expr * compileToBytecode(EvalState & state, Expr * root, std::string_view source)
{
    auto program = std::make_unique<BytecodeProgram>();
    std::filesystem::path cachePath;
    std::optional<std::string> cachedArtifact;
    if (state.settings.evalCompilerCache && !source.empty()) {
        try {
            cachePath = bytecodeCachePath(source);
            if (pathExists(cachePath)) {
                cachedArtifact = readFile(cachePath);
                if (auto count = cachedInstructionCount(*cachedArtifact))
                    program->reserve(*count);
                else
                    cachedArtifact.reset();
            }
        } catch (...) {
            cachedArtifact.reset();
        }
    }

    auto compiled = program->compile(state, root);
    uint64_t fallbackCount = 0;
    auto artifact = program->serialize();
    auto instructionCount = cachedInstructionCount(artifact).value_or(0);
    for (BytecodeProgram::Entry entry = 0; entry < instructionCount; ++entry)
        if (program->instruction(entry).op == BytecodeProgram::Op::Fallback)
            ++fallbackCount;
    if (fallbackCount && !state.settings.evalCompilerFallback)
        throw Error("evaluator bytecode contains %d unsupported instruction(s)", fallbackCount);
    if (!cachePath.empty()) {
        if (cachedArtifact && *cachedArtifact == artifact) {
            ++state.bytecodeStatistics.cacheHits;
        } else {
            ++state.bytecodeStatistics.cacheMisses;
            try {
                createDirs(cachePath.parent_path());
                auto [fd, temporary] = createTempFile(cachePath.parent_path(), ".eval-compiler-");
                writeFile(fd.get(), artifact);
                fd.close();
                std::filesystem::rename(temporary, cachePath);
                pruneBytecodeCache(cachePath.parent_path(), state.settings.evalCompilerCacheSize);
            } catch (...) {
            }
        }
    }

    ++state.bytecodeStatistics.programs;
    state.bytecodeStatistics.instructions += instructionCount;
    state.bytecodeStatistics.fallbackInstructions += fallbackCount;
    state.bytecodePrograms.push_back(std::move(program));
    return compiled;
}

void writeBytecodeStatistics(const EvalState & state) noexcept
{
    auto path = state.settings.evalCompilerStatsFile.get();
    if (path.empty())
        return;
    try {
        if (!path.parent_path().empty())
            createDirs(path.parent_path());
        auto & stats = state.bytecodeStatistics;
        nlohmann::json json{
            {"programs", stats.programs},
            {"instructions", stats.instructions},
            {"fallbackInstructions", stats.fallbackInstructions},
            {"evaluations", stats.evaluations},
            {"nativeEvaluations", stats.nativeEvaluations},
            {"jitAttempts", stats.jitAttempts},
            {"jitCompilations", stats.jitCompilations},
            {"cacheHits", stats.cacheHits},
            {"cacheMisses", stats.cacheMisses},
        };
        writeFile(path, json.dump(2) + "\n");
    } catch (...) {
    }
}

} // namespace nix
