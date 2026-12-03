//! Fuzzes the reader of the uplinks' ownership record (DESIGN.md section 9.2, row 138): the file the agent
//! keeps in its state directory, which anyone with write access there could have changed.
//!
//! No input may panic. Whatever reads writes back to a text that reads to the same record, and every name
//! in it is one the agent may write a flag for.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wgmesh_host::{IfName, UplinkRecord};

fuzz_target!(|data: &[u8]| {
    let Ok(record) = UplinkRecord::parse(data) else {
        return;
    };
    for name in record.flags().keys() {
        assert_eq!(IfName::new(name.as_str()), Ok(*name));
    }
    assert_eq!(UplinkRecord::parse(record.to_text().as_bytes()), Ok(record));
});
