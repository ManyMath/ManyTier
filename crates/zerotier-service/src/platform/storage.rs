use std::path::{Component, Path, PathBuf};

use tokio::fs;
use zerotier_node::traits::Storage;

/// Native filesystem-based storage.
pub struct NativeStorage {
    base_dir: PathBuf,
}

impl NativeStorage {
    pub fn new(base_dir: impl AsRef<Path>) -> std::io::Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&base_dir)?;
        Ok(Self { base_dir })
    }

    pub fn resolve(&self, key: &str) -> std::io::Result<PathBuf> {
        let key_path = Path::new(key);
        if key_path.as_os_str().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "storage key cannot be empty",
            ));
        }

        for component in key_path.components() {
            match component {
                Component::Normal(_) => {}
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsupported storage key: {key}"),
                    ));
                }
            }
        }

        Ok(self.base_dir.join(key_path))
    }
}

fn collect_keys(dir: &Path, root: &Path, keys: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_keys(&path, root, keys)?;
        } else if entry.file_type()?.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| std::io::Error::other("failed to relativize storage key"))?;
            keys.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }

    Ok(())
}

/// Keys holding secrets (`identity.secret`, `authtoken.secret`, ...) are
/// written owner-read/write only, as official ZeroTier does: the auth token
/// grants full control of the node's API and the identity secret is the node.
fn is_secret_key(key: &str) -> bool {
    key.ends_with(".secret")
}

#[cfg(unix)]
async fn write_private(path: &Path, value: &[u8]) -> std::io::Result<()> {
    let path = path.to_owned();
    let value = value.to_owned();
    // Keep the entire staged replacement on one blocking worker. Cancellation
    // cannot strand an async temporary file between individual filesystem calls.
    tokio::task::spawn_blocking(move || replace_private(&path, &value))
        .await
        .map_err(std::io::Error::other)?
}

/// Replace a secret with a fresh owner-only inode, so readers of an older
/// world-readable inode never observe the new secret. As with other storage
/// operations, the containing directory and its ancestors must be trusted;
/// this is not protection against an attacker who can replace parent paths.
#[cfg(unix)]
fn replace_private(path: &Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.nlink() != 1 => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "secret storage path must be a regular file with exactly one link",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    // Set permissions on the opened descriptor before writing secret bytes.
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(value)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(not(unix))]
async fn write_private(path: &Path, value: &[u8]) -> std::io::Result<()> {
    fs::write(path, value).await
}

/// Fix up a secret file left readable by others by an earlier version.
#[cfg(unix)]
async fn tighten_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(metadata) = fs::metadata(path).await else {
        return;
    };
    if metadata.permissions().mode() & 0o077 == 0 {
        return;
    }
    match fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await {
        Ok(()) => tracing::info!(
            path = %path.display(),
            "tightened permissions of secret file to 0600"
        ),
        Err(error) => tracing::warn!(
            path = %path.display(),
            error = %error,
            "secret file is readable by other users and could not be tightened"
        ),
    }
}

#[cfg(not(unix))]
async fn tighten_private(_path: &Path) {}

impl Storage for NativeStorage {
    type Error = std::io::Error;

    async fn load(&self, key: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        let path = self.resolve(key)?;
        match fs::read(&path).await {
            Ok(bytes) => {
                if is_secret_key(key) {
                    tighten_private(&path).await;
                }
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn store(&self, key: &str, value: &[u8]) -> Result<(), Self::Error> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        if is_secret_key(key) {
            write_private(&path, value).await
        } else {
            fs::write(path, value).await
        }
    }

    async fn delete(&self, key: &str) -> Result<(), Self::Error> {
        let path = self.resolve(key)?;
        match fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, Self::Error> {
        // The walk is synchronous; keep it off the async workers.
        let root = self.base_dir.clone();
        let mut keys = tokio::task::spawn_blocking(move || {
            let mut keys = Vec::new();
            collect_keys(&root, &root, &mut keys).map(|()| keys)
        })
        .await
        .map_err(std::io::Error::other)??;
        keys.retain(|key| key.starts_with(prefix));
        keys.sort();
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::NativeStorage;
    use zerotier_node::traits::Storage;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "manytier-native-storage-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn store_load_list_and_delete_roundtrip() {
        let dir = temp_dir("roundtrip");
        let storage = NativeStorage::new(&dir).unwrap();

        storage
            .store("identity/secret.txt", b"hello")
            .await
            .unwrap();

        assert_eq!(
            storage.load("identity/secret.txt").await.unwrap(),
            Some(b"hello".to_vec())
        );
        assert_eq!(
            storage.list_keys("identity").await.unwrap(),
            vec!["identity/secret.txt".to_string()]
        );

        storage.delete("identity/secret.txt").await.unwrap();
        assert_eq!(storage.load("identity/secret.txt").await.unwrap(), None);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn rejects_parent_dir_keys() {
        let dir = temp_dir("invalid");
        let storage = NativeStorage::new(&dir).unwrap();

        let error = storage.store("../escape", b"nope").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_secret_does_not_write_through_an_old_reader() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("old-reader");
        let storage = NativeStorage::new(&dir).unwrap();
        let path = dir.join("identity.secret");
        std::fs::write(&path, b"old public bytes").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut old_reader = std::fs::File::open(&path).unwrap();

        storage
            .store("identity.secret", b"new private bytes")
            .await
            .unwrap();

        let mut observed = Vec::new();
        old_reader.read_to_end(&mut observed).unwrap();
        assert_eq!(observed, b"old public bytes");
        assert_eq!(std::fs::read(&path).unwrap(), b"new private bytes");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            storage.list_keys("").await.unwrap(),
            vec!["identity.secret"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_writes_reject_links_without_changing_the_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = temp_dir("secret-links");
        let storage = NativeStorage::new(&dir).unwrap();
        let target = dir.join("public-target");
        let path = dir.join("identity.secret");
        std::fs::write(&target, b"leave unchanged").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        for hard_link in [false, true] {
            if hard_link {
                std::fs::hard_link(&target, &path).unwrap();
            } else {
                symlink(&target, &path).unwrap();
            }
            let error = storage
                .store("identity.secret", b"secret")
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(std::fs::read(&target).unwrap(), b"leave unchanged");
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o644
            );
            std::fs::remove_file(&path).unwrap();
        }
        assert_eq!(storage.list_keys("").await.unwrap(), vec!["public-target"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_keys_are_written_owner_only_and_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("secrets");
        let storage = NativeStorage::new(&dir).unwrap();

        storage.store("authtoken.secret", b"token").await.unwrap();
        let mode = std::fs::metadata(dir.join("authtoken.secret"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "fresh secret must be 0600, got {mode:o}"
        );

        // A world-readable file from an older version is tightened on load
        // and on overwrite.
        let stale = dir.join("identity.secret");
        std::fs::write(&stale, b"old").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            storage.load("identity.secret").await.unwrap(),
            Some(b"old".to_vec())
        );
        let mode = std::fs::metadata(&stale).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "loaded secret must be tightened, got {mode:o}"
        );

        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        storage.store("identity.secret", b"new").await.unwrap();
        let mode = std::fs::metadata(&stale).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "overwritten secret must be 0600, got {mode:o}"
        );
        assert_eq!(std::fs::read(&stale).unwrap(), b"new");

        // Non-secret files keep the caller's default mode, including a
        // restrictive umask (private CI uses 077). Do not change the process
        // umask in a parallel test: compare a normal file created alongside it.
        let reference = dir.join("normal-file");
        std::fs::write(&reference, b"reference").unwrap();
        let default_mode = std::fs::metadata(&reference).unwrap().permissions().mode();
        storage.store("identity.public", b"pub").await.unwrap();
        let mode = std::fs::metadata(dir.join("identity.public"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, default_mode & 0o777);
        let public = dir.join("identity.public");
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
        storage
            .store("identity.public", b"new public")
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&public).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(std::fs::read(&public).unwrap(), b"new public");

        std::fs::remove_dir_all(dir).unwrap();
    }
}
