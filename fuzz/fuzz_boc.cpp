// libFuzzer harness for TON BoC deserialization (untrusted-input entry point).
// Target: vm::std_boc_deserialize / std_boc_deserialize_multi
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/cellslice.h"
#include "td/utils/Slice.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  td::Slice s(data, size);
  // single-root path
  {
    auto r = vm::std_boc_deserialize(s, /*can_be_empty=*/true, /*allow_nonzero_level=*/true);
    if (r.is_ok()) {
      auto cell = r.move_as_ok();
      if (cell.not_null()) {
        // touch the parsed structure to exercise cell loading
        vm::CellSlice cs = vm::load_cell_slice(cell);
        (void)cs.size();
        (void)cs.size_refs();
      }
    }
  }
  // multi-root path
  {
    auto r = vm::std_boc_deserialize_multi(s, /*max_roots=*/1024);
    (void)r.is_ok();
  }
  return 0;
}
