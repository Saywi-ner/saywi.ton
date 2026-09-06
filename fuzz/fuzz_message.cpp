// libFuzzer harness for TON message TL-B parsing (untrusted input).
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/cellslice.h"
#include "block/block-auto.h"
#include "block/block-parse.h"
#include "td/utils/Slice.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) return 0;
  auto r = vm::std_boc_deserialize(td::Slice(data, size), true, true);
  if (r.is_error()) return 0;
  auto cell = r.move_as_ok();
  if (cell.is_null()) return 0;

  // Recursive TL-B validation of message/transaction structures on attacker cell.
  block::gen::t_MessageAny.validate_ref(1 << 20, cell);
  block::gen::t_Message_Any.validate_ref(1 << 20, cell);
  block::gen::t_Transaction.validate_ref(1 << 20, cell);
  block::gen::t_CommonMsgInfo.validate_ref(1 << 20, cell);

  // Hand-written CommonMsgInfo unpack from a slice.
  {
    vm::CellSlice cs = vm::load_cell_slice(cell);
    block::gen::CommonMsgInfo::Record_int_msg_info rec;
    (void)block::gen::t_CommonMsgInfo.unpack(cs, rec);
  }
  return 0;
}
