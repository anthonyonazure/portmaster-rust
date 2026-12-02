//! Windows OS integration (ETW) glue for the core service.
//!
//! On Windows this loads `portmaster-core.dll` from the binary directory
//! (`%ProgramFiles%\Portmaster` by default) and resolves its ETW entry
//! points, like Go, which resolves the DLL through the binary updater. On
//! other platforms the returned [`OsIntegration`] is a zero-sized no-op.
//!
//! Security: the DLL is loaded into the SYSTEM service, so it must come from a
//! directory only administrators can write. It is never loaded from the data
//! directory (`%ProgramData%\Portmaster`), where ordinary users can create
//! files unless its permissions have been locked down.

use std::path::{Path, PathBuf};

pub use pm_winplatform::integration::{EtwFunctions, IntegrationError, OsIntegration};

/// Path of the ETW integration DLL: always inside the binary directory.
pub fn integration_dll_path(bin_dir: &Path) -> PathBuf {
    bin_dir.join("portmaster-core.dll")
}

/// Creates the OS integration and tries to load the ETW DLL on Windows.
pub fn initialize(bin_dir: &Path) -> OsIntegration {
    #[cfg(windows)]
    let mut integration = OsIntegration::new();
    #[cfg(not(windows))]
    let integration = OsIntegration::new();

    #[cfg(windows)]
    {
        let dll_path = integration_dll_path(bin_dir);
        if dll_path.is_file() {
            if let Err(error) = integration.initialize(&dll_path.to_string_lossy()) {
                tracing::warn!(%error, "integration: failed to load portmaster-core.dll");
            } else {
                tracing::info!("integration: initialize successful");
            }
        } else {
            tracing::debug!("integration: portmaster-core.dll not present in binary directory");
        }
    }
    #[cfg(not(windows))]
    let _ = bin_dir;

    integration
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security regression: the DLL loaded into the SYSTEM service comes from
    /// the binary directory, never from the user-writable data directory.
    #[test]
    fn dll_is_loaded_from_bin_dir_only() {
        let bin = Path::new("bin-dir");
        let path = integration_dll_path(bin);
        assert_eq!(path, bin.join("portmaster-core.dll"));
        assert!(path.starts_with(bin));
    }
}
