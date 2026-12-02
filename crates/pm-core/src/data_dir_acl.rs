//! Locks down the permissions of the data directory at startup.
//!
//! Port of the intent of Go `utils.SetFilePermission(dataRoot,
//! PublicReadPermission)`: administrators and the service have full control,
//! ordinary users may only read. On Windows the default permissions of
//! `%ProgramData%` let every user create files and folders in subdirectories,
//! and the Rust port previously left them in place.
//!
//! This is a second layer of defence. The core no longer executes, loads or
//! serves code from the data directory on Windows, so a file planted before
//! this lock was applied is not run.

use std::path::Path;

/// Arguments for `icacls.exe` that give the directory a protected access list:
/// SYSTEM and Administrators full control, Users read and execute, inherited
/// by everything below, and nothing inherited from `%ProgramData%`.
///
/// Each argument is passed separately to the process (no shell), so the path
/// cannot inject options or commands.
pub fn icacls_lock_args(dir: &Path) -> Vec<std::ffi::OsString> {
    vec![
        dir.as_os_str().to_owned(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        "*S-1-5-18:(OI)(CI)F".into(),
        "*S-1-5-32-544:(OI)(CI)F".into(),
        "*S-1-5-32-545:(OI)(CI)RX".into(),
    ]
}

/// Arguments for `icacls.exe` that drop explicit entries someone may have
/// added to the directory itself, before the lock is applied.
pub fn icacls_reset_args(dir: &Path) -> Vec<std::ffi::OsString> {
    vec![dir.as_os_str().to_owned(), "/reset".into()]
}

/// Arguments for `icacls.exe` that make Administrators the owner of the
/// directory itself (an owner can always rewrite the access list).
pub fn icacls_owner_args(dir: &Path) -> Vec<std::ffi::OsString> {
    vec![dir.as_os_str().to_owned(), "/setowner".into(), "*S-1-5-32-544".into()]
}

/// Applies the lock to `dir`. Never follows a link: if `dir` is a symlink or
/// junction it is refused, because changing permissions as SYSTEM through a
/// link would change them on whatever it points to.
pub fn lock_down(dir: &Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(dir)
        .map_err(|error| format!("cannot inspect {}: {error}", dir.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{} is a link or junction; refusing to change its permissions",
            dir.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    platform_lock(dir)
}

#[cfg(windows)]
fn platform_lock(dir: &Path) -> Result<(), String> {
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let icacls = std::path::PathBuf::from(system_root)
        .join("System32")
        .join("icacls.exe");
    for args in [icacls_reset_args(dir), icacls_lock_args(dir), icacls_owner_args(dir)] {
        let output = std::process::Command::new(&icacls)
            .args(&args)
            .output()
            .map_err(|error| format!("failed to run {}: {error}", icacls.display()))?;
        if !output.status.success() {
            return Err(format!(
                "icacls {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stdout).trim()
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn platform_lock(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(dir)
        .map_err(|error| format!("cannot inspect {}: {error}", dir.display()))?
        .permissions()
        .mode();
    if mode & 0o022 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot chmod {}: {error}", dir.display()))?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn platform_lock(_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icacls_arguments_lock_the_directory() {
        let dir = Path::new(r"C:\ProgramData\Portmaster");
        let args: Vec<String> = icacls_lock_args(dir)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        // The path is its own argument; no shell is involved.
        assert_eq!(args[0], r"C:\ProgramData\Portmaster");
        assert!(args.contains(&"/inheritance:r".to_string()));
        assert!(args.contains(&"/grant:r".to_string()));
        assert!(args.contains(&"*S-1-5-18:(OI)(CI)F".to_string()));
        assert!(args.contains(&"*S-1-5-32-544:(OI)(CI)F".to_string()));
        // Users: read and execute only, never write.
        assert!(args.contains(&"*S-1-5-32-545:(OI)(CI)RX".to_string()));
        assert!(!args.iter().any(|a| a.contains("S-1-5-32-545") && (a.contains(":F") || a.contains("(M)") || a.contains("(W)"))));
        let reset: Vec<String> = icacls_reset_args(dir).into_iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(reset, vec![r"C:\ProgramData\Portmaster".to_string(), "/reset".to_string()]);
        let owner: Vec<String> = icacls_owner_args(dir).into_iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(owner[1..], ["/setowner".to_string(), "*S-1-5-32-544".to_string()]);
    }

    /// Security regression (Unix): a data directory others can write to is
    /// tightened to 0755.
    #[cfg(unix)]
    #[test]
    fn unix_data_dir_loses_group_and_other_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pm-core-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        lock_down(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link is never followed.
    #[cfg(unix)]
    #[test]
    fn refuses_a_symlinked_data_dir() {
        let base = std::env::temp_dir().join(format!("pm-core-acl-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(lock_down(&link).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
