#pragma once
///@file

#include "nix/expr/nixexpr.hh"
#include "nix/expr/jit.hh"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nix {

class EvalState;
class BytecodeCompiler;

/**
 * A compact evaluation program produced from a bound Nix AST.
 *
 * The initial bytecode deliberately reuses the evaluator's existing values,
 * environments, thunks, lambdas, and runtime helpers.  This keeps the
 * compiler an execution-engine change rather than a second implementation of
 * Nix semantics.
 */
class BytecodeProgram
{
public:
    using Entry = uint32_t;

    enum class Op : uint8_t {
        Fallback,
        Constant,
        Variable,
        Lambda,
        List,
        Let,
        With,
        If,
        Call,
        Not,
        Equal,
        NotEqual,
        And,
        Or,
        Implies,
        ConcatLists,
        ConcatStrings,
        Position,
    };

    struct Instruction
    {
        Op op = Op::Fallback;
        Expr * source = nullptr;
        std::vector<Entry> operands;
        uint64_t executions = 0;
        BytecodeNativeEntry nativeEntry = nullptr;
    };

private:
    std::vector<Instruction> instructions;
    std::vector<Expr *> entries;

    friend class BytecodeCompiler;

public:
    BytecodeProgram() = default;
    BytecodeProgram(const BytecodeProgram &) = delete;
    BytecodeProgram & operator=(const BytecodeProgram &) = delete;

    Expr * compile(EvalState & state, Expr * root);
    void eval(EvalState & state, Env & env, Entry entry, Value & value);
    void evalInterpreted(EvalState & state, Env & env, Entry entry, Value & value);
    bool evalBool(EvalState & state, Env & env, Entry operand, Entry source, std::string_view errorContext);
    void evalForUpdate(EvalState & state, Env & env, Entry entry, UpdateQueue & q, std::string_view errorCtx);

    const Instruction & instruction(Entry entry) const
    {
        assert(entry < instructions.size());
        return instructions[entry];
    }

    Expr & expression(Entry entry) const
    {
        assert(entry < entries.size());
        return *entries[entry];
    }

    void reserve(size_t count);
    std::string serialize() const;
};

/** Compile a bound AST and retain the resulting program in the EvalState. */
Expr * compileToBytecode(EvalState & state, Expr * root, std::string_view source = {});

/** Write compiler counters as JSON. Errors are deliberately ignored. */
void writeBytecodeStatistics(const EvalState & state) noexcept;

} // namespace nix
