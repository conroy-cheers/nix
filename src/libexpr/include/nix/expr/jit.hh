#pragma once
///@file

#include <cstdint>
#include <memory>

namespace nix {

class BytecodeProgram;
class EvalState;
struct Env;
struct Value;

using BytecodeNativeEntry = void (*)(EvalState *, Env *, Value *, BytecodeProgram *);

class BytecodeJit
{
    struct Impl;
    std::unique_ptr<Impl> impl;

public:
    BytecodeJit();
    ~BytecodeJit();

    BytecodeJit(const BytecodeJit &) = delete;
    BytecodeJit & operator=(const BytecodeJit &) = delete;

    BytecodeNativeEntry compile(BytecodeProgram & program, uint32_t entry);
};

bool bytecodeJitAvailable();

} // namespace nix
