//! `manytier identity generate|show` -- offline identity management.

use zerotier_crypto::identity::Identity;

/// Generate a new identity and write to identity.secret / identity.public.
pub fn generate() -> anyhow::Result<()> {
    let identity = generate_in(std::path::Path::new("."))?;
    println!("{}", identity.address.to_hex());
    Ok(())
}

/// Writes a new identity into `dir`. An identity already there is a node's
/// only copy of its address, so this refuses to replace one.
fn generate_in(dir: &std::path::Path) -> anyhow::Result<Identity> {
    for name in ["identity.secret", "identity.public"] {
        if std::fs::symlink_metadata(dir.join(name)).is_ok() {
            anyhow::bail!(
                "{name} already exists here. Move it away first, or run this in another folder."
            );
        }
    }

    let mut rng = GetrandomRng;
    let identity = Identity::generate(&mut rng)
        .map_err(|e| anyhow::anyhow!("identity generation failed: {:?}", e))?;

    // Write secret identity
    let secret_str = identity
        .to_secret_string()
        .ok_or_else(|| anyhow::anyhow!("generated identity has no secret key"))?;
    write_private(&dir.join("identity.secret"), secret_str.as_bytes())?;

    // Write public identity
    let public_str = identity.to_public_string();
    std::fs::write(dir.join("identity.public"), &public_str)?;

    Ok(identity)
}

/// Replace the identity atomically with a new owner-only inode. Tightening an
/// existing inode is insufficient: a reader that opened the old public file
/// could still read newly written secrets through its existing descriptor.
/// The containing directory must be trusted (as for other identity files).
#[cfg(unix)]
fn write_private(path: &std::path::Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.nlink() != 1 => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity.secret must be a regular file with exactly one link",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(value)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

// Windows retains inherited directory ACLs; Unix mode checks do not establish
// Windows confidentiality. A Windows ACL policy is a separate platform task.
#[cfg(not(unix))]
fn write_private(path: &std::path::Path, value: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, value)
}

/// Show existing identity from identity.secret file.
pub fn show() -> anyhow::Result<()> {
    let secret_str = std::fs::read_to_string("identity.secret")
        .or_else(|_| std::fs::read_to_string("/var/lib/manytier/identity.secret"))?;
    let identity = Identity::parse(secret_str.trim())
        .map_err(|e| anyhow::anyhow!("failed to parse identity: {:?}", e))?;
    println!("{}", identity.address.to_hex());
    Ok(())
}

/// RNG wrapper using getrandom directly to bridge rand_core version conflicts.
///
/// The dalek crates use rand_core 0.6 transitively while our workspace uses 0.9.
/// This wrapper implements rand_core::RngCore using getrandom to avoid
/// version-mismatch trait bound errors with OsRng.
struct GetrandomRng;

impl rand_core::RngCore for GetrandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        getrandom::getrandom(&mut buf).expect("getrandom failed");
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        getrandom::getrandom(&mut buf).expect("getrandom failed");
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("getrandom failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        getrandom::getrandom(dest).map_err(|_| {
            rand_core::Error::from(
                core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
            )
        })
    }
}

impl rand_core::CryptoRng for GetrandomRng {}

#[cfg(test)]
mod generate_tests {
    use super::generate_in;
    use std::fs;

    #[test]
    fn writes_a_new_identity_into_an_empty_folder() {
        let dir = tempfile::tempdir().unwrap();
        let identity = generate_in(dir.path()).unwrap();
        let public = fs::read_to_string(dir.path().join("identity.public")).unwrap();
        assert!(public.starts_with(&identity.address.to_hex()));
        assert!(dir.path().join("identity.secret").is_file());
    }

    #[test]
    fn refuses_to_replace_an_existing_identity() {
        for existing in ["identity.secret", "identity.public"] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(existing), b"keep me").unwrap();
            let error = generate_in(dir.path()).unwrap_err().to_string();
            assert!(error.contains(existing), "{error}");
            assert_eq!(fs::read(dir.path().join(existing)).unwrap(), b"keep me");
            let other = if existing == "identity.secret" {
                "identity.public"
            } else {
                "identity.secret"
            };
            assert!(!dir.path().join(other).exists());
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::write_private;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn creates_private_secret_and_tightens_existing_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.secret");
        write_private(&path, b"first secret").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&path).unwrap(), b"first secret");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, b"new").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            b"new",
            "old contents must be truncated"
        );
    }

    #[test]
    fn replacing_public_file_does_not_expose_new_secret_to_existing_readers() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.secret");
        fs::write(&path, b"old secret").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut old_reader = fs::File::open(&path).unwrap();
        write_private(&path, b"new secret").unwrap();
        let mut bytes = Vec::new();
        old_reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"old secret");
        assert_eq!(fs::read(&path).unwrap(), b"new secret");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn rejects_symlinks_without_modifying_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("identity.secret");
        fs::write(&target, b"unchanged").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&target, &link).unwrap();
        assert!(write_private(&link, b"secret").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn rejects_hard_links_without_truncating_or_chmodding() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("identity.secret");
        fs::write(&target, b"unchanged").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&target, &link).unwrap();
        assert!(write_private(&link, b"secret").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn rejects_directories() {
        let dir = tempfile::tempdir().unwrap();
        assert!(write_private(dir.path(), b"secret").is_err());
    }
}
