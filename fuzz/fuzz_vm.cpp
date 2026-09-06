// libFuzzer harness for the TON Virtual Machine (TVM) executing untrusted code.
// Deserializes attacker bytes into a code cell and runs it under a strict gas
// limit, exercising arith/cell/dict/continuation opcodes. Bounds runaway loops
// via gas; catches VM exceptions.
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/cellslice.h"
#include "vm/vm.h"
#include "vm/stack.hpp"
#include "vm/excno.hpp"
#include "td/utils/Slice.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  vm::init_vm().ensure();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) return 0;
  auto r = vm::std_boc_deserialize(td::Slice(data, size), true, true);
  if (r.is_error()) return 0;
  auto cell = r.move_as_ok();
  if (cell.is_null()) return 0;

  try {
    auto cs = vm::load_cell_slice_ref(cell);
    td::Ref<vm::Stack> stack{true};
    vm::GasLimits gas{10000 /*limit*/, 10000 /*max*/};
    long long steps = 0;
    // global_version 9 enables the current opcode set.
    (void)vm::run_vm_code(cs, stack, /*flags=*/0, /*data_ptr=*/nullptr, vm::VmLog::Null(),
                          &steps, &gas, /*libraries=*/{}, /*init_c7=*/{}, /*actions_ptr=*/nullptr,
                          /*global_version=*/9);
  } catch (const vm::VmError&) {
    // expected: invalid code / cell underflow / type check etc.
  } catch (const vm::VmFatal&) {
  } catch (...) {
  }
  return 0;
}
