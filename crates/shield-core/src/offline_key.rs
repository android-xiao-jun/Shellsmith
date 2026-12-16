//! USB 受控预置的包外密钥记录；记录只交给管理员，不能随 APK 分发。
use anyhow::{Context, Result};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub(crate) const ENDPOINT: &str = "https://offline.shellsmith.invalid";
pub(crate) const PROVIDER_PACKAGE: &str = "dev.shellsmith.offlinekeys";

/// 仅在最终包提交时发布。取消或签名失败时丢弃尚未发布的记录。
pub struct PendingKey {
    pub(crate) file: NamedTempFile,
    pub(crate) path: PathBuf,
}

pub(crate) fn stage(
    path: &Path,
    package: &str,
    certificate: &str,
    token: &str,
    ikm: &[u8],
) -> Result<PendingKey> {
    anyhow::ensure!(ikm.len() == 32, "预置 IKM 必须为 32 字节");
    let record = serde_json::json!({
        "schema_version": 1, "package": package, "certificate_sha256": certificate,
        "token": token, "ikm_hex": ikm.iter().map(|v| format!("{v:02x}")).collect::<String>()
    });
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = NamedTempFile::new_in(parent).context("无法暂存预置密钥记录")?;
    serde_json::to_writer(&mut file, &record)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    Ok(PendingKey {
        file,
        path: path.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn 预置记录禁止覆盖且限制权限() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("key.json");
        super::stage(&path, "fixture.app", &"A".repeat(64), "token", &[7; 32])
            .unwrap()
            .file
            .persist_noclobber(&path)
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let record: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert_eq!(record["package"], "fixture.app");
        assert_eq!(record["ikm_hex"], "07".repeat(32));
        assert!(
            super::stage(&path, "other.app", &"B".repeat(64), "token", &[8; 32])
                .unwrap()
                .file
                .persist_noclobber(&path)
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
