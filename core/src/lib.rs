pub mod bluetooth;
pub mod encryption;
pub mod framing;
pub mod history;

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
pub mod windows_ble;

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
pub mod windows_ble_peripheral;

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
pub mod linux_ble;

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
pub mod linux_ble_peripheral;

#[cfg(test)]
mod tests;

