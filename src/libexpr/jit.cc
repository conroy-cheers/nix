#include "nix/expr/jit.hh"

#include "nix/expr/bytecode.hh"
#include "nix/expr/eval.hh"
#include "nix/util/error.hh"

#include "expr-config-private.hh"

#if HAVE_LLVM_JIT
#  include <llvm/ExecutionEngine/Orc/ExecutionUtils.h>
#  include <llvm/ExecutionEngine/Orc/LLJIT.h>
#  include <llvm/ExecutionEngine/Orc/ThreadSafeModule.h>
#  include <llvm/IR/IRBuilder.h>
#  include <llvm/IR/LLVMContext.h>
#  include <llvm/IR/Module.h>
#  include <llvm/Support/Error.h>
#  include <llvm/Support/TargetSelect.h>
#endif

#include <atomic>
#include <mutex>
#include <string>

namespace nix {

extern "C" void
nixBytecodeEvalEntry(BytecodeProgram * program, EvalState * state, Env * env, uint32_t entry, Value * value)
{
    program->eval(*state, *env, entry, *value);
}

enum class JitBoolContext : uint32_t {
    Branch,
    Not,
    AndLeft,
    AndRight,
    OrLeft,
    OrRight,
    ImpliesLeft,
    ImpliesRight,
};

extern "C" bool nixBytecodeEvalBool(
    BytecodeProgram * program, EvalState * state, Env * env, uint32_t operand, uint32_t source, uint32_t context)
{
    auto errorContext = [context]() -> std::string_view {
        switch (static_cast<JitBoolContext>(context)) {
        case JitBoolContext::Branch:
            return "while evaluating a branch condition";
        case JitBoolContext::Not:
            return "in the argument of the not operator";
        case JitBoolContext::AndLeft:
            return "in the left operand of the AND (&&) operator";
        case JitBoolContext::AndRight:
            return "in the right operand of the AND (&&) operator";
        case JitBoolContext::OrLeft:
            return "in the left operand of the OR (||) operator";
        case JitBoolContext::OrRight:
            return "in the right operand of the OR (||) operator";
        case JitBoolContext::ImpliesLeft:
            return "in the left operand of the IMPL (->) operator";
        case JitBoolContext::ImpliesRight:
            return "in the right operand of the IMPL (->) operator";
        }
        unreachable();
    }();
    return program->evalBool(*state, *env, operand, source, errorContext);
}

extern "C" void nixBytecodeMkBool(Value * value, bool result)
{
    value->mkBool(result);
}

#if HAVE_LLVM_JIT

struct BytecodeJit::Impl
{
    std::unique_ptr<llvm::orc::LLJIT> jit;
    std::atomic<uint64_t> nextSymbol{0};

    Impl()
    {
        static std::once_flag initialized;
        std::call_once(initialized, []() {
            llvm::InitializeNativeTarget();
            llvm::InitializeNativeTargetAsmPrinter();
        });

        auto created = llvm::orc::LLJITBuilder().create();
        if (!created)
            throw Error("creating LLVM evaluator JIT: %s", llvm::toString(created.takeError()));
        jit = std::move(*created);

        llvm::orc::MangleAndInterner mangle(jit->getExecutionSession(), jit->getDataLayout());
        llvm::orc::SymbolMap symbols;
        symbols[mangle("nixBytecodeEvalEntry")] = llvm::orc::ExecutorSymbolDef(
            llvm::orc::ExecutorAddr::fromPtr(&nixBytecodeEvalEntry), llvm::JITSymbolFlags::Exported);
        symbols[mangle("nixBytecodeEvalBool")] = llvm::orc::ExecutorSymbolDef(
            llvm::orc::ExecutorAddr::fromPtr(&nixBytecodeEvalBool), llvm::JITSymbolFlags::Exported);
        symbols[mangle("nixBytecodeMkBool")] = llvm::orc::ExecutorSymbolDef(
            llvm::orc::ExecutorAddr::fromPtr(&nixBytecodeMkBool), llvm::JITSymbolFlags::Exported);
        if (auto error = jit->getMainJITDylib().define(llvm::orc::absoluteSymbols(std::move(symbols))))
            throw Error("registering LLVM evaluator JIT runtime: %s", llvm::toString(std::move(error)));
    }
};

BytecodeJit::BytecodeJit()
    : impl(std::make_unique<Impl>())
{
}

BytecodeJit::~BytecodeJit() = default;

BytecodeNativeEntry BytecodeJit::compile(BytecodeProgram & program, uint32_t entry)
{
    auto & instruction = program.instruction(entry);
    using Op = BytecodeProgram::Op;
    if (instruction.op != Op::If && instruction.op != Op::Not && instruction.op != Op::And && instruction.op != Op::Or
        && instruction.op != Op::Implies)
        return nullptr;

    auto context = std::make_unique<llvm::LLVMContext>();
    auto module = std::make_unique<llvm::Module>("nix-eval-jit", *context);
    module->setDataLayout(impl->jit->getDataLayout());

    auto * pointer = llvm::PointerType::getUnqual(*context);
    auto * nativeType =
        llvm::FunctionType::get(llvm::Type::getVoidTy(*context), {pointer, pointer, pointer, pointer}, false);
    auto symbolName = "nixBytecodeEntry" + std::to_string(impl->nextSymbol.fetch_add(1));
    auto * function = llvm::Function::Create(nativeType, llvm::Function::ExternalLinkage, symbolName, module.get());

    auto * evalType = llvm::FunctionType::get(
        llvm::Type::getVoidTy(*context), {pointer, pointer, pointer, llvm::Type::getInt32Ty(*context), pointer}, false);
    auto eval = module->getOrInsertFunction("nixBytecodeEvalEntry", evalType);
    auto * boolType = llvm::FunctionType::get(
        llvm::Type::getInt1Ty(*context),
        {pointer,
         pointer,
         pointer,
         llvm::Type::getInt32Ty(*context),
         llvm::Type::getInt32Ty(*context),
         llvm::Type::getInt32Ty(*context)},
        false);
    auto evalBool = module->getOrInsertFunction("nixBytecodeEvalBool", boolType);
    auto * mkBoolType =
        llvm::FunctionType::get(llvm::Type::getVoidTy(*context), {pointer, llvm::Type::getInt1Ty(*context)}, false);
    auto mkBool = module->getOrInsertFunction("nixBytecodeMkBool", mkBoolType);

    auto args = function->arg_begin();
    llvm::Value * state = &*args++;
    llvm::Value * env = &*args++;
    llvm::Value * value = &*args++;
    llvm::Value * programPointer = &*args++;

    auto block = llvm::BasicBlock::Create(*context, "entry", function);
    llvm::IRBuilder<> builder(block);
    auto i32 = [&](uint32_t value) { return llvm::ConstantInt::get(llvm::Type::getInt32Ty(*context), value); };
    auto evaluate = [&](uint32_t operand) {
        builder.CreateCall(eval, {programPointer, state, env, i32(operand), value});
    };
    auto evaluateBool = [&](uint32_t operand, JitBoolContext boolContext) {
        return builder.CreateCall(
            evalBool, {programPointer, state, env, i32(operand), i32(entry), i32(static_cast<uint32_t>(boolContext))});
    };

    if (instruction.op == Op::If) {
        auto condition = evaluateBool(instruction.operands[0], JitBoolContext::Branch);
        auto thenBlock = llvm::BasicBlock::Create(*context, "then", function);
        auto elseBlock = llvm::BasicBlock::Create(*context, "else", function);
        auto returnBlock = llvm::BasicBlock::Create(*context, "return", function);
        builder.CreateCondBr(condition, thenBlock, elseBlock);
        builder.SetInsertPoint(thenBlock);
        evaluate(instruction.operands[1]);
        builder.CreateBr(returnBlock);
        builder.SetInsertPoint(elseBlock);
        evaluate(instruction.operands[2]);
        builder.CreateBr(returnBlock);
        builder.SetInsertPoint(returnBlock);
        builder.CreateRetVoid();
    } else if (instruction.op == Op::Not) {
        auto operand = evaluateBool(instruction.operands[0], JitBoolContext::Not);
        builder.CreateCall(mkBool, {value, builder.CreateNot(operand)});
        builder.CreateRetVoid();
    } else {
        auto isAnd = instruction.op == Op::And;
        auto isOr = instruction.op == Op::Or;
        auto leftContext = isAnd  ? JitBoolContext::AndLeft
                           : isOr ? JitBoolContext::OrLeft
                                  : JitBoolContext::ImpliesLeft;
        auto rightContext = isAnd  ? JitBoolContext::AndRight
                            : isOr ? JitBoolContext::OrRight
                                   : JitBoolContext::ImpliesRight;
        auto left = evaluateBool(instruction.operands[0], leftContext);
        auto rightBlock = llvm::BasicBlock::Create(*context, "right", function);
        auto shortBlock = llvm::BasicBlock::Create(*context, "short", function);
        auto returnBlock = llvm::BasicBlock::Create(*context, "return", function);
        if (isAnd || !isOr)
            builder.CreateCondBr(left, rightBlock, shortBlock);
        else
            builder.CreateCondBr(left, shortBlock, rightBlock);

        builder.SetInsertPoint(rightBlock);
        auto right = evaluateBool(instruction.operands[1], rightContext);
        builder.CreateCall(mkBool, {value, right});
        builder.CreateBr(returnBlock);

        builder.SetInsertPoint(shortBlock);
        builder.CreateCall(mkBool, {value, llvm::ConstantInt::getBool(*context, !isAnd)});
        builder.CreateBr(returnBlock);

        builder.SetInsertPoint(returnBlock);
        builder.CreateRetVoid();
    }

    if (auto error = impl->jit->addIRModule(llvm::orc::ThreadSafeModule(std::move(module), std::move(context))))
        throw Error("adding evaluator JIT module: %s", llvm::toString(std::move(error)));

    auto found = impl->jit->lookup(symbolName);
    if (!found)
        throw Error("looking up evaluator JIT entry: %s", llvm::toString(found.takeError()));
    return found->toPtr<BytecodeNativeEntry>();
}

bool bytecodeJitAvailable()
{
    return true;
}

#else

struct BytecodeJit::Impl
{};

BytecodeJit::BytecodeJit()
{
    throw Error("this Nix build does not include LLVM JIT support");
}

BytecodeJit::~BytecodeJit() = default;

BytecodeNativeEntry BytecodeJit::compile(BytecodeProgram &, uint32_t)
{
    return nullptr;
}

bool bytecodeJitAvailable()
{
    return false;
}

#endif

} // namespace nix
