use forensic_rs::capabilities::CapabilityValue;
use forensic_rs::prelude::*;

pub mod app;
pub mod app_file;
pub mod app_shortcut;
pub mod dev_container;
pub mod dev_interface;
pub mod dev_pnp;
pub mod dev_usb_hub;
pub mod drv_binary;
pub mod drv_package;

pub(crate) fn empty_string<E>(_: E) -> RegValue {
    RegValue::new_sz("")
}

pub(crate) fn empty_u32<E>(_: E) -> RegValue {
    RegValue::DWord(0)
}
pub(crate) fn empty_u64<E>(_: E) -> RegValue {
    RegValue::QWord(0)
}

pub(crate) fn read_value_string_or_empty(key: &OwnedRegKey, name: &str) -> String {
    key.value(name)
        .unwrap_or_else(empty_string)
        .try_into()
        .unwrap_or_default()
}

pub(crate) fn read_value_u32_or_empty(key: &OwnedRegKey, name: &str) -> u32 {
    key.value(name)
        .unwrap_or_else(empty_u32)
        .try_into()
        .unwrap_or_default()
}

pub(crate) fn read_value_u64_or_empty(key: &OwnedRegKey, name: &str) -> u64 {
    key.value(name)
        .unwrap_or_else(empty_u64)
        .try_into()
        .unwrap_or_default()
}

/// Maps a record's last-write timestamp to a `CapabilityValue`, used by every
/// `From<&T> for CapabilityValue` impl in this module's submodules.
pub(crate) fn timestamp_to_capability_value(ts: Option<ForensicTimestamp>) -> CapabilityValue {
    ts.map(CapabilityValue::Timestamp)
        .unwrap_or(CapabilityValue::Null)
}
