// Differential libFuzzer harness: runs the same TVM code under two global
// versions and flags SILENT SEMANTIC DRIFT — same control outcome (exit code)
// but a different resulting stack. Such divergences are consensus-relevant:
// a node on version N and one on N-1 would compute different state from the
// same input. Divergent inputs are saved to fuzz/divergences/ for review
// (execution continues; not every divergence is a bug — version gates exist).
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/cellslice.h"
#include "vm/vm.h"
#include "vm/stack.hpp"
#include "vm/excno.hpp"
#include "td/utils/Slice.h"
#include "td/utils/filesystem.h"
#include "td/utils/misc.h"
#include <atomic>

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  vm::init_vm().ensure();
  return 0;
}

struct RunResult {
  int exit_code = -0x10000;
  bool ok = false;             // stack serialized successfully
  vm::CellHash stack_hash{};
};

static RunResult run_at(td::Ref<vm::Cell> code_cell, int version) {
  RunResult res;
  try {
    auto cs = vm::load_cell_slice_ref(code_cell);
    td::Ref<vm::Stack> stack{true};
    vm::GasLimits gas{10000, 10000};
    long long steps = 0;
    res.exit_code = vm::run_vm_code(cs, stack, 0, nullptr, vm::VmLog::Null(), &steps, &gas, {}, {}, nullptr, version);
    vm::CellBuilder cb;
    if (stack.not_null() && stack->serialize(cb)) {
      auto r = cb.finalize_novm();
      if (r.not_null()) { res.stack_hash = r->get_hash(); res.ok = true; }
    }
  } catch (const vm::VmError& e) {
    res.exit_code = ~e.get_errno();
  } catch (const vm::VmFatal&) {
    res.exit_code = -0x20000;
  } catch (...) {
    res.exit_code = -0x30000;
  }
  return res;
}

static std::atomic<int> g_saved{0};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 8192) return 0;
  auto r = vm::std_boc_deserialize(td::Slice(data, size), true, true);
  if (r.is_error()) return 0;
  auto cell = r.move_as_ok();
  if (cell.is_null()) return 0;

  RunResult a = run_at(cell, 9);
  RunResult b = run_at(cell, 8);

  // High-signal: same control outcome, both stacks serialized, different result.
  if (a.exit_code == b.exit_code && a.ok && b.ok && a.stack_hash != b.stack_hash) {
    int n = g_saved.fetch_add(1);
    if (n < 200) {
      auto path = PSTRING() << "fuzz/divergences/div_" << n << "_exit" << a.exit_code;
      td::write_file(path, td::Slice(data, size)).ignore();
    }
  }
  return 0;
}
