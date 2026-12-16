use anyhow::{Context, Result};

use crate::protect::native_alias::NativeAliasProtocol;

const STANDARD_RUNTIME_PROTOCOL: u32 = 2;
const MEMORY_RUNTIME_PROTOCOL: u32 = 3;
const NATIVE_MEMORY_RUNTIME_PROTOCOL: u32 = 4;
const CACHE_SCHEMA: u32 = 1;
const MEMORY_DEX_MIN_API: u32 = 31;

#[derive(Debug, Clone)]
pub(crate) struct RuntimeMetadata {
    pub(crate) stub_application: String,
    pub(crate) stub_component_factory: Option<String>,
    pub(crate) native_alias: NativeAliasProtocol,
    pub(crate) runtime_ui: bool,
    pub(crate) environment_policy: bool,
    pub(crate) memory_dex: bool,
    pub(crate) memory_dex_required: bool,
    pub(crate) native_so_memory: bool,
    pub(crate) native_archive_refs: bool,
    pub(crate) dex_file_streaming: bool,
    pub(crate) offline_key_provider: bool,
    pub(crate) byos_remote_key: bool,
    pub(crate) byos_auth: Option<crate::ByosAuth>,
    pub(crate) risk_events_v1: bool,
    pub(crate) protected_resources_v1: bool,
    pub(crate) xop_pvm2: bool,
    /// 壳运行时静态链入的 Xop 解释器支持的最高 PVM2 镜像格式版本。
    /// 旧资源包没有该字段时为 None；启用 PVM2 必须重建资源包。
    pub(crate) xop_pvm2_format: Option<u32>,
    pub(crate) xop_vm_bridge: Option<String>,
    pub(crate) xop_vm_bridge_method: Option<String>,
    pub(crate) assets_pas2: bool,
    pub(crate) assets_bridge: Option<String>,
    pub(crate) assets_bridge_method: Option<String>,
    pub(crate) native_so_text: bool,
    pub(crate) native_so_functions: bool,
    /// 支持的 SO 密钥表格式；缺失时不得生成要求完整密文校验的新严格产物。
    pub(crate) native_so_format: Option<u32>,
}

impl RuntimeMetadata {
    pub(crate) fn parse(json: &str) -> Result<Self> {
        let runtime_protocol =
            parse_u32(json, "runtime_protocol").context("metadata.json 缺少 runtime_protocol")?;
        let cache_schema =
            parse_u32(json, "cache_schema").context("metadata.json 缺少 cache_schema")?;
        let environment_policy = parse_bool(json, "environment_policy")
            .context("metadata.json 缺少 environment_policy")?;
        let memory_dex = parse_bool(json, "memory_dex").context("metadata.json 缺少 memory_dex")?;
        let document: serde_json::Value =
            serde_json::from_str(json).context("Runtime 元数据不是有效 JSON")?;
        let memory_dex_required = match document.get("memory_dex_required") {
            None => false,
            Some(value) => value
                .as_bool()
                .context("memory_dex_required 必须是布尔值")?,
        };
        let native_so_memory = match document.get("native_so_memory") {
            None => false,
            Some(value) => value.as_bool().context("native_so_memory 必须是布尔值")?,
        };
        let native_archive_refs = match document.get("native_archive_refs") {
            None => false,
            Some(value) => value
                .as_bool()
                .context("native_archive_refs 必须是布尔值")?,
        };
        anyhow::ensure!(
            !native_archive_refs
                || (parse_u32(json, "min_android_api").is_some_and(|api| api >= 21)
                    && parse_u32(json, "native_so_format") == Some(4)),
            "原生归档引用需要 API 21 以上及 PSO4 Runtime"
        );
        anyhow::ensure!(
            !native_so_memory
                || (runtime_protocol == NATIVE_MEMORY_RUNTIME_PROTOCOL
                    && memory_dex_required
                    && parse_u32(json, "native_so_format") == Some(4)
                    && (parse_bool(json, "byos_remote_key") == Some(true)
                        || parse_bool(json, "offline_key_provider") == Some(true))),
            "SO 内存候选需要协议 4、必须内存 DEX、PSO4 和包外密钥能力"
        );
        anyhow::ensure!(
            !memory_dex_required || memory_dex,
            "必须内存加载需要内存 Runtime"
        );
        anyhow::ensure!(
            !memory_dex_required || parse_u32(json, "min_android_api") == Some(MEMORY_DEX_MIN_API),
            "必须内存 Runtime 的最低 API 必须为 {MEMORY_DEX_MIN_API}"
        );
        let byos_remote_key = parse_bool(json, "byos_remote_key").unwrap_or(false);
        let byos_auth: Option<crate::ByosAuth> = if byos_remote_key {
            anyhow::ensure!(
                parse_u32(json, "byos_fetch_protocol") == Some(2),
                "BYOS 资源需支持加密取钥协议 2，请重建"
            );
            Some(
                parse_string(json, "byos_auth")
                    .context("BYOS 资源缺少授权方式")?
                    .parse()
                    .map_err(anyhow::Error::msg)?,
            )
        } else {
            None
        };
        let risk_events_v1 = parse_bool(json, "risk_events_v1").unwrap_or(false);
        anyhow::ensure!(
            !risk_events_v1 || byos_auth == Some(crate::ByosAuth::DeviceApproval),
            "风险事件协议需要设备批准运行时"
        );
        if let Some(auth) = byos_auth {
            anyhow::ensure!(
                parse_u32(json, "min_android_api")
                    == Some(if memory_dex_required {
                        MEMORY_DEX_MIN_API
                    } else {
                        auth.min_android_api()
                    }),
                "BYOS {} Runtime 的最低 API 必须为 {}，请重建对应资源",
                auth.as_str(),
                auth.min_android_api()
            );
        }
        // 旧资源包不具备已静态链入的 Xop 解释器，缺失时必须失败关闭。
        let xop_pvm2 = parse_bool(json, "xop_pvm2").unwrap_or(false);
        let (xop_vm_bridge, xop_vm_bridge_method) = if xop_pvm2 {
            let bridge =
                parse_string(json, "xop_vm_bridge").context("metadata.json 缺少 xop_vm_bridge")?;
            let method = parse_string(json, "xop_vm_bridge_method")
                .context("metadata.json 缺少 xop_vm_bridge_method")?;
            if !is_java_class_name(&bridge) {
                anyhow::bail!("metadata.json 的 xop_vm_bridge 不是有效类名");
            }
            if !is_java_identifier(&method) {
                anyhow::bail!("metadata.json 的 xop_vm_bridge_method 不是有效方法名");
            }
            (Some(bridge), Some(method))
        } else {
            (None, None)
        };
        let assets_pas2 = parse_bool(json, "assets_pas2").unwrap_or(false);
        let (assets_bridge, assets_bridge_method) = if assets_pas2 {
            let bridge =
                parse_string(json, "assets_bridge").context("metadata.json 缺少 assets_bridge")?;
            let method = parse_string(json, "assets_bridge_method")
                .context("metadata.json 缺少 assets_bridge_method")?;
            if !is_java_class_name(&bridge) || !is_java_identifier(&method) {
                anyhow::bail!("metadata.json 的 PAS2 bridge 契约无效");
            }
            (Some(bridge), Some(method))
        } else {
            (None, None)
        };
        let native_so_text = parse_bool(json, "native_so_text").unwrap_or(false);
        let native_so_functions = parse_bool(json, "native_so_functions").unwrap_or(false);
        if cache_schema != CACHE_SCHEMA {
            anyhow::bail!("不支持的 DEX 缓存协议: {cache_schema}");
        }
        let stub_component_factory = match (runtime_protocol, memory_dex) {
            // 标准资源只接受文件路径专用入口，不能误用旧的内存模式工厂。
            (STANDARD_RUNTIME_PROTOCOL, false) => match document.get("file_component_factory") {
                None => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .context("file_component_factory 必须是类名")?
                        .to_owned(),
                ),
            },
            (MEMORY_RUNTIME_PROTOCOL, true) | (NATIVE_MEMORY_RUNTIME_PROTOCOL, true) => {
                anyhow::ensure!(
                    runtime_protocol != NATIVE_MEMORY_RUNTIME_PROTOCOL || native_so_memory,
                    "协议 4 需要显式 SO 内存能力"
                );
                let min_api = parse_u32(json, "memory_dex_min_api")
                    .context("metadata.json 缺少 memory_dex_min_api")?;
                if min_api != MEMORY_DEX_MIN_API {
                    anyhow::bail!("不支持的内存 DEX 最低 API: {min_api}");
                }
                Some(
                    parse_string(json, "stub_component_factory")
                        .context("metadata.json 缺少 stub_component_factory")?,
                )
            }
            (STANDARD_RUNTIME_PROTOCOL, true) | (MEMORY_RUNTIME_PROTOCOL, false) => {
                anyhow::bail!("Runtime 协议与内存 DEX 能力声明不一致");
            }
            _ => anyhow::bail!("不支持的 Runtime 资源协议: {runtime_protocol}"),
        };
        let stub_application = parse_string(json, "stub_application")
            .context("metadata.json 缺少 stub_application")?;
        if !is_java_class_name(&stub_application) {
            anyhow::bail!("metadata.json 的 stub_application 不是有效类名");
        }
        if let Some(factory) = stub_component_factory.as_deref() {
            if !is_java_class_name(factory) || factory == stub_application {
                anyhow::bail!("metadata.json 的组件工厂不是有效的独立类名");
            }
        }
        Ok(Self {
            runtime_ui: parse_bool(json, "runtime_ui").unwrap_or(false),
            stub_application,
            stub_component_factory,
            native_alias: NativeAliasProtocol::parse(json)?,
            environment_policy,
            memory_dex,
            memory_dex_required,
            native_so_memory,
            native_archive_refs,
            dex_file_streaming: parse_bool(json, "dex_file_streaming").unwrap_or(false),
            offline_key_provider: parse_bool(json, "offline_key_provider").unwrap_or(false),
            byos_remote_key,
            byos_auth,
            risk_events_v1,
            protected_resources_v1: parse_bool(json, "protected_resources_v1").unwrap_or(false),
            xop_pvm2,
            xop_pvm2_format: parse_u32(json, "xop_pvm2_format"),
            xop_vm_bridge,
            xop_vm_bridge_method,
            assets_pas2,
            assets_bridge,
            assets_bridge_method,
            native_so_text,
            native_so_functions,
            native_so_format: parse_u32(json, "native_so_format"),
        })
    }
}

fn is_java_class_name(value: &str) -> bool {
    !value.is_empty() && value.split('.').all(is_java_identifier)
}

fn is_java_identifier(value: &str) -> bool {
    let mut characters = value.chars();
    matches!(characters.next(), Some(first) if first.is_ascii_alphabetic() || first == '_' || first == '$')
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || character == '_' || character == '$'
        })
}

fn value_after_key<'a>(json: &'a str, field: &str) -> Option<&'a str> {
    let needle = format!("\"{field}\"");
    let after_key = &json[json.find(&needle)? + needle.len()..];
    after_key
        .trim_start()
        .strip_prefix(':')
        .map(str::trim_start)
}

fn parse_string(json: &str, field: &str) -> Option<String> {
    let value = value_after_key(json, field)?.strip_prefix('"')?;
    Some(value[..value.find('"')?].to_string())
}

fn parse_u32(json: &str, field: &str) -> Option<u32> {
    let value = value_after_key(json, field)?;
    let end = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    value[..end].parse().ok()
}

fn parse_bool(json: &str, field: &str) -> Option<bool> {
    let value = value_after_key(json, field)?;
    if value.starts_with("true") {
        Some(true)
    } else if value.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const METADATA: &str = r#"{
        "stub_application":"msk.d",
        "native_library":"libmocikashield.so",
        "native_name_placeholder":"mocikanativeslot",
        "native_name_length":16,
        "native_name_scheme":1,
        "runtime_protocol":2,
        "cache_schema":1,
        "environment_policy":false,
        "memory_dex":false
    }"#;

    #[test]
    fn byos_requires_explicit_mode_and_encrypted_fetch_protocol() {
        for auth in [
            crate::ByosAuth::DeviceApproval,
            crate::ByosAuth::PlayIntegrity,
        ] {
            let mode = auth.as_str();
            let min_api = auth.min_android_api();
            let json = METADATA.replace("\"memory_dex\":false", &format!("\"memory_dex\":false,\"byos_remote_key\":true,\"byos_auth\":\"{mode}\",\"byos_fetch_protocol\":2,\"min_android_api\":{min_api}"));
            assert!(!RuntimeMetadata::parse(&json).unwrap().risk_events_v1);
            let risk = json.replace(
                "\"memory_dex\":false",
                "\"memory_dex\":false,\"risk_events_v1\":true",
            );
            assert_eq!(
                RuntimeMetadata::parse(&risk).is_ok(),
                auth == crate::ByosAuth::DeviceApproval
            );
            assert_eq!(
                RuntimeMetadata::parse(&json)
                    .unwrap()
                    .byos_auth
                    .unwrap()
                    .as_str(),
                mode
            );
            for invalid in [
                json.replace(mode, "none"),
                json.replace("\"byos_fetch_protocol\":2", "\"byos_fetch_protocol\":1"),
                json.replace(
                    &format!("\"min_android_api\":{min_api}"),
                    "\"min_android_api\":23",
                ),
                json.replace(
                    &format!("\"min_android_api\":{min_api}"),
                    "\"min_android_api\":30",
                ),
                json.replace(
                    &format!("\"min_android_api\":{min_api}"),
                    &format!(
                        "\"min_android_api\":{}",
                        if min_api == 24 { 29 } else { 24 }
                    ),
                ),
            ] {
                assert!(RuntimeMetadata::parse(&invalid).is_err());
            }
        }
        assert!(RuntimeMetadata::parse(METADATA)
            .unwrap()
            .byos_auth
            .is_none());
    }

    #[test]
    fn parses_supported_capabilities() {
        let metadata = RuntimeMetadata::parse(METADATA).unwrap();
        assert_eq!(metadata.stub_application, "msk.d");
        assert_eq!(metadata.native_alias.name_length, 16);
        assert!(!metadata.environment_policy);
        assert!(!metadata.memory_dex);
        assert!(!metadata.runtime_ui);
        assert!(!metadata.xop_pvm2);
        assert!(!metadata.assets_pas2);
        assert!(!metadata.native_so_text);
        assert!(!metadata.native_so_functions);
        assert_eq!(metadata.native_so_format, None);
        assert!(metadata.stub_component_factory.is_none());
    }

    #[test]
    fn 标准资源只选择专用组件工厂并拒绝无效入口() {
        let mut json: serde_json::Value = serde_json::from_str(METADATA).unwrap();
        json["stub_component_factory"] = "msk.Memory".into();
        let parse = |v: &serde_json::Value| RuntimeMetadata::parse(&v.to_string());
        assert!(parse(&json).unwrap().stub_component_factory.is_none());
        json["file_component_factory"] = "msk.Standard".into();
        let metadata = parse(&json).unwrap();
        assert_eq!(
            metadata.stub_component_factory.as_deref(),
            Some("msk.Standard")
        );
        assert!(!metadata.memory_dex);
        for bad in [
            "".into(),
            "bad factory".into(),
            "msk.d".into(),
            false.into(),
            serde_json::Value::Null,
        ] {
            json["file_component_factory"] = bad;
            assert!(parse(&json).is_err());
        }
    }

    #[test]
    fn parses_native_so_text_capability() {
        let metadata = RuntimeMetadata::parse(&METADATA.replace(
            "\"memory_dex\":false",
            "\"memory_dex\":false,\n        \"native_so_text\":true",
        ))
        .unwrap();
        assert!(metadata.native_so_text);
    }

    #[test]
    fn parses_native_so_function_capability() {
        let metadata = RuntimeMetadata::parse(&METADATA.replace(
            "\"memory_dex\":false",
            "\"memory_dex\":false,\n        \"native_so_functions\":true,\n        \"native_so_format\":4",
        ))
        .unwrap();
        assert!(metadata.native_so_functions);
        assert_eq!(metadata.native_so_format, Some(4));
    }

    #[test]
    fn 原生归档引用必须显式声明兼容运行时() {
        let supported = METADATA.replace("\"memory_dex\":false",
            "\"memory_dex\":false,\"native_archive_refs\":true,\"min_android_api\":21,\"native_so_format\":4");
        assert!(
            RuntimeMetadata::parse(&supported)
                .unwrap()
                .native_archive_refs
        );
        assert!(
            !RuntimeMetadata::parse(METADATA)
                .unwrap()
                .native_archive_refs
        );
        for invalid in [
            supported.replace(
                "\"native_archive_refs\":true",
                "\"native_archive_refs\":\"true\"",
            ),
            supported.replace("\"min_android_api\":21", "\"min_android_api\":19"),
            supported.replace("\"native_so_format\":4", "\"native_so_format\":2"),
            supported.replace("\"native_so_format\":4", "\"native_so_format\":3"),
        ] {
            assert!(RuntimeMetadata::parse(&invalid).is_err());
        }
    }

    #[test]
    fn parses_embedded_xop_pvm2_capability() {
        let metadata = RuntimeMetadata::parse(&METADATA.replace(
            "\"memory_dex\":false",
            "\"memory_dex\":false,\n        \"xop_pvm2\":true,\n        \"xop_vm_bridge\":\"msk.v\",\n        \"xop_vm_bridge_method\":\"a\"",
        ))
        .unwrap();
        assert!(metadata.xop_pvm2);
        assert_eq!(metadata.xop_vm_bridge.as_deref(), Some("msk.v"));
        assert_eq!(metadata.xop_vm_bridge_method.as_deref(), Some("a"));
    }

    #[test]
    fn parses_pas2_asset_bridge() {
        let metadata = RuntimeMetadata::parse(&METADATA.replace(
            "\"memory_dex\":false",
            "\"memory_dex\":false,\n        \"assets_pas2\":true,\n        \"assets_bridge\":\"msk.a\",\n        \"assets_bridge_method\":\"open\"",
        ))
        .unwrap();
        assert!(metadata.assets_pas2);
        assert_eq!(metadata.assets_bridge.as_deref(), Some("msk.a"));
        assert_eq!(metadata.assets_bridge_method.as_deref(), Some("open"));
    }

    #[test]
    fn rejects_unsupported_or_inconsistent_protocol() {
        for value in ["true", "\"true\"", "null", "1"] {
            assert!(RuntimeMetadata::parse(&METADATA.replace(
                "\"memory_dex\":false",
                &format!("\"memory_dex\":false,\"memory_dex_required\":{value}")
            ))
            .is_err());
        }
        assert!(RuntimeMetadata::parse(
            &METADATA.replace("\"runtime_protocol\":2", "\"runtime_protocol\":3")
        )
        .is_err());
        assert!(RuntimeMetadata::parse(
            &METADATA.replace("\"memory_dex\":false", "\"memory_dex\":true")
        )
        .is_err());
    }

    #[test]
    fn parses_memory_candidate_protocol() {
        let candidate = METADATA
            .replace("\"runtime_protocol\":2", "\"runtime_protocol\":3")
            .replace(
                "\"memory_dex\":false",
                "\"memory_dex\":true,\n        \"memory_dex_min_api\":31,\n        \"stub_component_factory\":\"msk.f\"",
            );
        let metadata = RuntimeMetadata::parse(&candidate).unwrap();
        assert!(metadata.memory_dex);
        for min_api in [21, 30, 31, 32] {
            let required = candidate.replace(
                "\"memory_dex\":true",
                &format!("\"memory_dex\":true,\"memory_dex_required\":true,\"min_android_api\":{min_api}"),
            );
            assert_eq!(RuntimeMetadata::parse(&required).is_ok(), min_api == 31);
        }
        assert_eq!(metadata.stub_component_factory.as_deref(), Some("msk.f"));
    }

    #[test]
    fn 原生内存候选拒绝包内密钥和不完整能力() {
        let candidate = METADATA
            .replace("\"runtime_protocol\":2", "\"runtime_protocol\":4")
            .replace(
                "\"memory_dex\":false",
                r#""memory_dex":true,
                "memory_dex_min_api":31,"stub_component_factory":"msk.f",
                "memory_dex_required":true,"min_android_api":31,
                "native_so_memory":true,"native_so_format":4,
                "byos_remote_key":true,"byos_auth":"device_approval","byos_fetch_protocol":2"#,
            );
        assert!(RuntimeMetadata::parse(&candidate).unwrap().native_so_memory);
        let offline = candidate.replace(
            "\"byos_remote_key\":true",
            "\"byos_remote_key\":false,\"offline_key_provider\":true",
        );
        assert!(RuntimeMetadata::parse(&offline).unwrap().native_so_memory);
        assert!(RuntimeMetadata::parse(&offline.replace(
            "\"offline_key_provider\":true",
            "\"offline_key_provider\":false"
        ))
        .is_err());
        for (before, after) in [
            ("\"runtime_protocol\":4", "\"runtime_protocol\":3"),
            (
                "\"memory_dex_required\":true",
                "\"memory_dex_required\":false",
            ),
            ("\"byos_remote_key\":true", "\"byos_remote_key\":false"),
            ("\"native_so_format\":4", "\"native_so_format\":2"),
            ("\"native_so_format\":4", "\"native_so_format\":3"),
            ("\"native_so_memory\":true", "\"native_so_memory\":false"),
            ("\"native_so_memory\":true", "\"native_so_memory\":\"true\""),
        ] {
            assert!(RuntimeMetadata::parse(&candidate.replace(before, after)).is_err());
        }
    }

    #[test]
    fn rejects_invalid_candidate_factory_name() {
        let candidate = METADATA
            .replace("\"runtime_protocol\":2", "\"runtime_protocol\":3")
            .replace(
                "\"memory_dex\":false",
                "\"memory_dex\":true,\n        \"memory_dex_min_api\":31,\n        \"stub_component_factory\":\"invalid factory\"",
            );
        assert!(RuntimeMetadata::parse(&candidate).is_err());
    }
}
