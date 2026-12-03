//! USB 受控预置的包外密钥记录；记录只交给管理员，不能随 APK 分发。
use anyhow::{Context, Result};
use std::{fs::OpenOptions, io::Write, path::Path};

pub(crate) const ENDPOINT: &str = "https://offline.shellsmith.invalid";
pub(crate) const PROVIDER_PACKAGE: &str = "dev.shellsmith.offlinekeys";

pub(crate) fn export(
    path: &Path,
    package: &str,
    certificate: &str,
    token: &str,
    ikm: &[u8],
) -> Result<()> {
    anyhow::ensure!(ikm.len() == 32, "预置 IKM 必须为 32 字节");
    let record = serde_json::json!({
        "schema_version": 1, "package": package, "certificate_sha256": certificate,
        "token": token, "ikm_hex": ikm.iter().map(|v| format!("{v:02x}")).collect::<String>()
    });
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .context("预置密钥记录必须使用不存在的新文件路径")?;
    let result = serde_json::to_writer(&mut file, &record)
        .map_err(anyhow::Error::from)
        .and_then(|_| {
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        });
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn 预置记录禁止覆盖且限制权限() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("key.json");
        super::export(&path, "fixture.app", &"A".repeat(64), "token", &[7; 32]).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(super::export(&path, "other.app", &"B".repeat(64), "token", &[8; 32]).is_err());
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
