pub mod bluetooth;
pub mod encryption;
pub mod framing;
pub mod history;
pub mod sos;

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
pub mod windows_ble;

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
pub mod windows_ble_peripheral;

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
pub mod windows_sos;

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
pub mod linux_ble;

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
pub mod linux_ble_peripheral;

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
pub mod linux_sos;

#[cfg(test)]
mod tests;

