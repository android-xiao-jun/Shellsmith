use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::args::{
    AiResistanceArg, ChannelBatchArgs, EnvironmentPolicyArg, KeystoreTypeArg, ProtectArgs,
    ProtectionProfileArg, SignArgs,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliConfig {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    protect: ProtectConfig,
    #[serde(default)]
    sign: SignConfig,
    #[serde(default)]
    channel: ChannelConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectConfig {
    protected_resource_manifest: Option<PathBuf>,
    #[serde(default)]
    runtime_ui: shield_core::RuntimeUiProtection,
    ui_packer: Option<PathBuf>,
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    apktool: Option<PathBuf>,
    resources: Option<PathBuf>,
    apksigner: Option<PathBuf>,
    environment_policy: Option<String>,
    profile: Option<String>,
    ai_resistance: Option<String>,
    pvm2_required_methods: Option<PathBuf>,
    native_vmp_evidence: Option<PathBuf>,
    #[serde(default)]
    native_so_force_include: Vec<String>,
    large_heap: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignConfig {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    keystore: Option<PathBuf>,
    key_alias: Option<String>,
    keystore_type: Option<String>,
    apksigner: Option<PathBuf>,
    v1: Option<bool>,
    v2: Option<bool>,
    v3: Option<bool>,
    v4: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelConfig {
    input: Option<PathBuf>,
    channels_file: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    #[serde(default)]
    force: bool,
}

impl CliConfig {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("读取 CLI 配置文件失败: {}", path.display()))?;
        let mut config: Self = toml::from_str(&content)
            .with_context(|| format!("解析 CLI 配置文件失败: {}", path.display()))?;
        if config.schema_version != 1 {
            bail!(
                "不支持的 CLI 配置版本 {}，当前仅支持 1",
                config.schema_version
            );
        }
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.resolve_relative_paths(base);
        Ok(config)
    }

    pub(crate) fn merge_protect(&self, args: ProtectArgs) -> Result<ResolvedProtectArgs> {
        Ok(ResolvedProtectArgs {
            offline_key_output: args.offline_key_output,
            protected_resource_manifest: args
                .protected_resource_manifest
                .or_else(|| self.protect.protected_resource_manifest.clone()),
            byos_endpoint: args.byos_endpoint,
            byos_api_key: args.byos_api_key,
            byos_auth: args.byos_auth,
            runtime_cert_sha256: args.runtime_cert_sha256,
            expected_output_cert_sha256: args.expected_output_cert_sha256,
            runtime_ui: args.runtime_ui.resolve(self.protect.runtime_ui.clone())?,
            ui_packer: args
                .runtime_ui
                .ui_packer
                .clone()
                .or_else(|| self.protect.ui_packer.clone()),
            excluded_abis: args.exclude_abis,
            input: required_path(args.input.or_else(|| self.protect.input.clone()), "--input")?,
            output: required_path(
                args.output.or_else(|| self.protect.output.clone()),
                "--output",
            )?,
            apktool: args.apktool.or_else(|| self.protect.apktool.clone()),
            resources: args.resources.or_else(|| self.protect.resources.clone()),
            apksigner: args.apksigner.or_else(|| self.protect.apksigner.clone()),
            environment_policy: args
                .environment_policy
                .or(parse_environment_policy(
                    self.protect.environment_policy.as_deref(),
                )?)
                .unwrap_or_default(),
            profile: args
                .profile
                .or(parse_protection_profile(self.protect.profile.as_deref())?)
                .unwrap_or_default(),
            ai_resistance: args
                .ai_resistance
                .or(parse_ai_resistance(self.protect.ai_resistance.as_deref())?)
                .unwrap_or_default(),
            xop_pvm2_packer: args.xop_pvm2_packer,
            xop_true_vmp_prefix: args.xop_true_vmp_prefix,
            pvm2_required_methods: args
                .pvm2_required_methods
                .or_else(|| self.protect.pvm2_required_methods.clone()),
            native_vmp_evidence: args
                .native_vmp_evidence
                .or_else(|| self.protect.native_vmp_evidence.clone()),
            native_so_force_include: if args.native_so_force_include.is_empty() {
                self.protect.native_so_force_include.clone()
            } else {
                args.native_so_force_include
            },
            large_heap: args
                .large_heap
                .or(parse_large_heap(self.protect.large_heap.as_deref())?)
                .unwrap_or_default()
                .as_option(),
            protect_route_assets: args.protect_route_assets,
            json: args.json,
            verbose: args.verbose,
        })
    }

    pub(crate) fn merge_channel(&self, args: ChannelBatchArgs) -> Result<ResolvedChannelArgs> {
        let input = required_path(args.input.or_else(|| self.channel.input.clone()), "--input")?;
        let channels_file = required_path(
            args.channels_file
                .or_else(|| self.channel.channels_file.clone()),
            "--channels-file",
        )?;
        let output_dir = args
            .output_dir
            .or_else(|| self.channel.output_dir.clone())
            .unwrap_or_else(|| {
                input
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join("channels")
            });
        Ok(ResolvedChannelArgs {
            input,
            channels_file,
            output_dir,
            force: args.force || self.channel.force,
            json: args.json,
        })
    }

    pub(crate) fn merge_sign(&self, args: SignArgs) -> Result<ResolvedSignArgs> {
        let ks_pass = args
            .ks_pass
            .context("缺少 Keystore 密码，请使用 --ks-pass 或 MOCIKA_SHIELD_KS_PASS")?;
        Ok(ResolvedSignArgs {
            input: required_path(args.input.or_else(|| self.sign.input.clone()), "--input")?,
            output: required_path(args.output.or_else(|| self.sign.output.clone()), "--output")?,
            keystore: required_path(args.ks.or_else(|| self.sign.keystore.clone()), "--ks")?,
            key_alias: args
                .key_alias
                .or_else(|| self.sign.key_alias.clone())
                .context("缺少签名 Alias，请使用 --key-alias 或在配置文件中设置")?,
            key_password: args.key_pass.unwrap_or_else(|| ks_pass.clone()),
            keystore_password: ks_pass,
            keystore_type: args
                .ks_type
                .or(parse_keystore_type(self.sign.keystore_type.as_deref())?)
                .unwrap_or_default(),
            apksigner: args.apksigner.or_else(|| self.sign.apksigner.clone()),
            v1: args.v1.or(self.sign.v1).unwrap_or(true),
            v2: args.v2.or(self.sign.v2).unwrap_or(true),
            v3: args.v3.or(self.sign.v3).unwrap_or(true),
            v4: args.v4.or(self.sign.v4).unwrap_or(false),
            json: args.json,
        })
    }

    fn resolve_relative_paths(&mut self, base: &Path) {
        for path in [
            &mut self.protect.input,
            &mut self.protect.output,
            &mut self.protect.apktool,
            &mut self.protect.ui_packer,
            &mut self.protect.resources,
            &mut self.protect.apksigner,
            &mut self.protect.pvm2_required_methods,
            &mut self.protect.native_vmp_evidence,
            &mut self.protect.protected_resource_manifest,
            &mut self.sign.input,
            &mut self.sign.output,
            &mut self.sign.keystore,
            &mut self.sign.apksigner,
            &mut self.channel.input,
            &mut self.channel.channels_file,
            &mut self.channel.output_dir,
        ] {
            if let Some(value) = path.as_mut().filter(|value| value.is_relative()) {
                *value = base.join(&*value);
            }
        }
    }
}

pub(crate) struct ResolvedProtectArgs {
    pub offline_key_output: Option<PathBuf>,
    pub protected_resource_manifest: Option<PathBuf>,
    pub byos_endpoint: Option<String>,
    pub byos_api_key: Option<String>,
    pub byos_auth: Option<shield_core::ByosAuth>,
    pub runtime_cert_sha256: Option<String>,
    pub expected_output_cert_sha256: Option<String>,
    pub runtime_ui: shield_core::RuntimeUiProtection,
    pub ui_packer: Option<PathBuf>,
    pub excluded_abis: Vec<String>,
    pub input: PathBuf,
    pub output: PathBuf,
    pub apktool: Option<PathBuf>,
    pub resources: Option<PathBuf>,
    pub apksigner: Option<PathBuf>,
    pub environment_policy: EnvironmentPolicyArg,
    pub profile: ProtectionProfileArg,
    pub ai_resistance: AiResistanceArg,
    pub xop_pvm2_packer: Option<PathBuf>,
    pub xop_true_vmp_prefix: Vec<String>,
    pub pvm2_required_methods: Option<PathBuf>,
    pub native_vmp_evidence: Option<PathBuf>,
    pub native_so_force_include: Vec<String>,
    pub large_heap: Option<bool>,
    pub protect_route_assets: bool,
    pub json: bool,
    pub verbose: bool,
}

pub(crate) struct ResolvedSignArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub keystore: PathBuf,
    pub key_alias: String,
    pub keystore_password: String,
    pub key_password: String,
    pub keystore_type: KeystoreTypeArg,
    pub apksigner: Option<PathBuf>,
    pub v1: bool,
    pub v2: bool,
    pub v3: bool,
    pub v4: bool,
    pub json: bool,
}

pub(crate) struct ResolvedChannelArgs {
    pub input: PathBuf,
    pub channels_file: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
    pub json: bool,
}

fn parse_large_heap(value: Option<&str>) -> Result<Option<crate::args::LargeHeapArg>> {
    value
        .map(|value| match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(crate::args::LargeHeapArg::Auto),
            "on" | "true" => Ok(crate::args::LargeHeapArg::On),
            "off" | "false" => Ok(crate::args::LargeHeapArg::Off),
            _ => bail!("large_heap 仅支持 auto、on 或 off"),
        })
        .transpose()
}

fn required_path(value: Option<PathBuf>, flag: &str) -> Result<PathBuf> {
    value.with_context(|| format!("缺少必填参数 {flag}，请通过命令行或配置文件提供"))
}

fn parse_environment_policy(value: Option<&str>) -> Result<Option<EnvironmentPolicyArg>> {
    value
        .map(|value| match value {
            "compatible" => Ok(EnvironmentPolicyArg::Compatible),
            "strict" => Ok(EnvironmentPolicyArg::Strict),
            _ => bail!("environment_policy 仅支持 compatible 或 strict"),
        })
        .transpose()
}

fn parse_protection_profile(value: Option<&str>) -> Result<Option<ProtectionProfileArg>> {
    value
        .map(|value| match value.to_ascii_lowercase().as_str() {
            "compat" | "compatible" => Ok(ProtectionProfileArg::Compat),
            "balanced" | "balance" => Ok(ProtectionProfileArg::Balanced),
            "strict" => Ok(ProtectionProfileArg::Strict),
            _ => bail!("profile 仅支持 compat、balanced 或 strict"),
        })
        .transpose()
}

fn parse_ai_resistance(value: Option<&str>) -> Result<Option<AiResistanceArg>> {
    value
        .map(|value| match value.to_ascii_lowercase().as_str() {
            "off" | "disabled" => Ok(AiResistanceArg::Off),
            "balanced" | "default" => Ok(AiResistanceArg::Balanced),
            "high" | "strict" => Ok(AiResistanceArg::High),
            _ => bail!("ai_resistance 仅支持 off、balanced 或 high"),
        })
        .transpose()
}

fn parse_keystore_type(value: Option<&str>) -> Result<Option<KeystoreTypeArg>> {
    value
        .map(|value| match value.to_ascii_lowercase().as_str() {
            "jks" => Ok(KeystoreTypeArg::Jks),
            "pkcs12" | "p12" => Ok(KeystoreTypeArg::Pkcs12),
            _ => bail!("keystore_type 仅支持 jks 或 pkcs12"),
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    #[test]
    fn 界面策略命令行关闭可覆盖配置名单且非法值拒绝() {
        use clap::Parser;
        let config: CliConfig = toml::from_str(
            r#"
schema_version = 1
[protect]
input = "input.apk"
output = "output.apk"
[protect.runtime_ui]
secure_screen = true
screen_exempt_activities = ["com.example.ShareActivity"]
adb_policy = "report"
"#,
        )
        .unwrap();
        let cli = crate::args::Cli::try_parse_from([
            "shield",
            "protect",
            "--secure-screen=false",
            "--adb-policy",
            "block",
        ])
        .unwrap();
        let crate::args::Commands::Protect(args) = cli.command else {
            panic!("命令类型错误")
        };
        let options = config.merge_protect(args).unwrap().runtime_ui;
        assert!(!options.secure_screen);
        assert!(options.screen_exempt_activities.is_empty());
        assert_eq!(options.adb_policy, shield_core::AdbPolicy::Block);
        assert!(
            crate::args::Cli::try_parse_from(["shield", "protect", "--adb-policy", "allow"])
                .is_err()
        );
    }

    #[test]
    fn 排除架构参数仅对本次命令有效() {
        use clap::Parser;
        let cli = crate::args::Cli::try_parse_from([
            "shield",
            "protect",
            "-i",
            "input.apk",
            "-o",
            "output.apk",
            "--exclude-abis",
            "mips,mips64,armeabi",
        ])
        .unwrap();
        let crate::args::Commands::Protect(args) = cli.command else {
            panic!("应解析为加固命令")
        };
        assert_eq!(args.exclude_abis, ["mips", "mips64", "armeabi"]);
        assert!(crate::args::ProtectArgs::default().exclude_abis.is_empty());
    }
    use super::*;

    #[test]
    fn 配置相对路径以配置文件目录为基准() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("shield-cli.toml");
        std::fs::write(
            &config_path,
            r#"
schema_version = 1

[protect]
input = "input.apk"
output = "out/protected.apk"
environment_policy = "strict"
"#,
        )
        .unwrap();

        let config = CliConfig::load(Some(&config_path)).unwrap();
        let resolved = config.merge_protect(ProtectArgs::default()).unwrap();
        assert_eq!(resolved.input, temp.path().join("input.apk"));
        assert_eq!(resolved.output, temp.path().join("out/protected.apk"));
        assert!(matches!(
            resolved.environment_policy,
            EnvironmentPolicyArg::Strict
        ));
    }

    #[test]
    fn 命令行参数覆盖配置文件() {
        let config: CliConfig = toml::from_str(
            r#"
schema_version = 1
[protect]
input = "config.apk"
output = "config-out.apk"
"#,
        )
        .unwrap();
        let args = ProtectArgs {
            expected_output_cert_sha256: Some("AB".repeat(32)),
            input: Some(PathBuf::from("cli.apk")),
            output: Some(PathBuf::from("cli-out.apk")),
            ..ProtectArgs::default()
        };
        let resolved = config.merge_protect(args).unwrap();
        assert_eq!(resolved.expected_output_cert_sha256, Some("AB".repeat(32)));
        assert_eq!(resolved.input, PathBuf::from("cli.apk"));
        assert_eq!(resolved.output, PathBuf::from("cli-out.apk"));
    }

    #[test]
    fn 渠道配置按配置文件目录解析且命令行优先() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("shield-cli.toml");
        std::fs::write(
            &config_path,
            r#"
schema_version = 1

[channel]
input = "app.apk"
channels_file = "channels.txt"
output_dir = "out"
force = true
"#,
        )
        .unwrap();

        let config = CliConfig::load(Some(&config_path)).unwrap();
        let resolved = config.merge_channel(ChannelBatchArgs::default()).unwrap();
        assert_eq!(resolved.input, temp.path().join("app.apk"));
        assert_eq!(resolved.channels_file, temp.path().join("channels.txt"));
        assert_eq!(resolved.output_dir, temp.path().join("out"));
        assert!(resolved.force);

        let cli = ChannelBatchArgs {
            input: Some(PathBuf::from("cli.apk")),
            channels_file: Some(PathBuf::from("cli.txt")),
            output_dir: None,
            force: false,
            json: true,
        };
        let resolved = config.merge_channel(cli).unwrap();
        assert_eq!(resolved.input, PathBuf::from("cli.apk"));
        assert_eq!(resolved.channels_file, PathBuf::from("cli.txt"));
        assert_eq!(resolved.output_dir, temp.path().join("out"));
        assert!(resolved.json);
    }

    #[test]
    fn 渠道输出目录默认位于输入_apk_同目录() {
        let config: CliConfig = toml::from_str("schema_version = 1").unwrap();
        let resolved = config
            .merge_channel(ChannelBatchArgs {
                input: Some(PathBuf::from("/tmp/app.apk")),
                channels_file: Some(PathBuf::from("channels.txt")),
                ..ChannelBatchArgs::default()
            })
            .unwrap();
        assert_eq!(resolved.output_dir, PathBuf::from("/tmp/channels"));
    }

    #[test]
    fn 签名密码不会从配置文件读取() {
        let error = toml::from_str::<CliConfig>(
            r#"
schema_version = 1
[sign]
input = "input.apk"
output = "signed.apk"
keystore = "release.jks"
key_alias = "release"
keystore_password = "secret"
"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn 未知配置版本会被拒绝() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("shield-cli.toml");
        std::fs::write(&config_path, "schema_version = 2\n").unwrap();
        let error = CliConfig::load(Some(&config_path)).unwrap_err();
        assert!(error.to_string().contains("当前仅支持 1"));
    }
}
