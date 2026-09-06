// libFuzzer harness for TON masterchain config parsing (block::Config).
// Deserializes attacker bytes into a cell, treats it as a config dictionary
// root, and exercises the typed config-parameter parsers (TL-B unpack paths).
#include "vm/boc.h"
#include "vm/cells.h"
#include "vm/cellslice.h"
#include "vm/dict.h"
#include "block/mc-config.h"
#include "td/utils/Slice.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) return 0;
  auto r = vm::std_boc_deserialize(td::Slice(data, size), true, true);
  if (r.is_error()) return 0;
  auto cell = r.move_as_ok();
  if (cell.is_null()) return 0;

  try {
    // 1) param-dict enumeration
    (void)block::Config::unpack_param_dict(cell);
    // 2) full config unpack, then typed param parsers
    auto rc = block::Config::unpack_config(cell, td::Bits256::zero(), 0);
    if (rc.is_ok()) {
      auto cfg = rc.move_as_ok();
      (void)cfg->get_size_limits_config();
      (void)cfg->get_gas_limits_prices(false);
      (void)cfg->get_gas_limits_prices(true);
      (void)cfg->get_msg_prices(false);
      (void)cfg->get_msg_prices(true);
      (void)cfg->get_storage_prices();
      (void)cfg->get_block_limits(false);
      (void)cfg->get_block_limits(true);
      (void)cfg->get_special_smartcontracts();
      (void)cfg->get_dns_root_addr();
      (void)cfg->get_validator_registry_config();
      try { (void)cfg->get_catchain_validators_config(); } catch (...) {}
      try { (void)cfg->get_burning_config(); } catch (...) {}
    }
  } catch (...) {
  }
  return 0;
}
