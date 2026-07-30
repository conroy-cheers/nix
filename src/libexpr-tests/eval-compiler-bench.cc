#include <benchmark/benchmark.h>

#include "nix/expr/eval-inline.hh"
#include "nix/expr/eval-settings.hh"
#include "nix/expr/jit.hh"
#include "nix/fetchers/fetch-settings.hh"
#include "nix/store/store-open.hh"

namespace nix {

static constexpr std::string_view compilerBenchmarkExpression = R"(
  let
    fold = n: acc:
      if n == 0 then acc
      else fold (n - 1) (acc + n);
  in fold 128 0
)";

static void BM_EvalCompiler(benchmark::State & benchmarkState, EvalCompilerMode mode)
{
    if (mode == EvalCompilerMode::jit && !bytecodeJitAvailable()) {
        benchmarkState.SkipWithError("LLVM evaluator JIT is not enabled");
        return;
    }

    for (auto _ : benchmarkState) {
        benchmarkState.PauseTiming();
        auto store = openStore("dummy://");
        fetchers::Settings fetchSettings{};
        bool readOnlyMode = true;
        EvalSettings settings{readOnlyMode};
        settings.nixPath = {};
        settings.evalCompilerMode = mode;
        settings.evalCompilerCache = false;
        auto state = std::make_shared<EvalState>(LookupPath{}, store, fetchSettings, settings, nullptr);
        auto expr =
            state->parseExprFromString(std::string{compilerBenchmarkExpression}, state->rootPath(CanonPath::root));
        if (mode == EvalCompilerMode::jit) {
            Value warmup;
            state->eval(expr, warmup);
            state->forceValue(warmup, noPos);
        }
        benchmarkState.ResumeTiming();

        Value value;
        state->eval(expr, value);
        state->forceValue(value, noPos);
        if (value.type() != nInt || value.integer().value != 8256) {
            benchmarkState.SkipWithError("evaluator compiler returned an incorrect result");
            break;
        }
        benchmark::DoNotOptimize(value);
    }
}

BENCHMARK_CAPTURE(BM_EvalCompiler, TreeInterpreter, EvalCompilerMode::off);
BENCHMARK_CAPTURE(BM_EvalCompiler, Bytecode, EvalCompilerMode::bytecode);
BENCHMARK_CAPTURE(BM_EvalCompiler, LLVMJit, EvalCompilerMode::jit);

} // namespace nix
