mod anti_debug;
mod assets_pas2;
mod bin_loader;
mod crypto;
mod native_so;
mod root_environment;
mod route_assets;
mod xop_pvm2;

use std::ffi::c_void;

use jni::objects::{JByteArray, JByteBuffer, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jint, jobject, jobjectArray, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use jni::NativeMethod;

/// 只收敛加载器内部错误；已挂起的 Java 异常（包括业务异常和 OOM）保持原样。
fn throw_loader_error(env: &mut JNIEnv, class: &str, code: &str, detail: impl std::fmt::Display) {
    if matches!(env.exception_check(), Ok(false)) {
        let _ = env.throw_new(class, loader_error_message(code, detail));
    }
}

fn loader_error_message(code: &str, detail: impl std::fmt::Display) -> String {
    if cfg!(debug_assertions) {
        format!("{code}: {detail}")
    } else {
        code.to_owned()
    }
}

#[cfg(test)]
mod loader_error_tests {
    #[test]
    fn 加载错误仅在调试构建保留细节() {
        let text = super::loader_error_message("L10", "算法、偏移与本机路径");
        assert_eq!(
            text,
            if cfg!(debug_assertions) {
                "L10: 算法、偏移与本机路径"
            } else {
                "L10"
            }
        );
    }
}

/// 动态注册 native 方法，使 Rust 函数名不出现在 .dynsym，切断符号可读性。
///
/// # Safety
///
/// `vm` 必须由 Android Runtime 按 JNI 规范传入，并在本次调用期间保持有效。
#[no_mangle]
pub unsafe extern "C" fn JNI_OnLoad(
    vm: *mut jni::sys::JavaVM,
    _reserved: *mut c_void,
) -> jni::sys::jint {
    let vm = match unsafe { jni::JavaVM::from_raw(vm) } {
        Ok(v) => v,
        Err(_) => return jni::sys::JNI_ERR,
    };
    let mut env = match vm.get_env() {
        Ok(e) => e,
        Err(_) => return jni::sys::JNI_ERR,
    };
    let class = match env.find_class(env!("STUB_BINLOADER_CLASS")) {
        Ok(c) => c,
        Err(_) => return jni::sys::JNI_ERR,
    };
    let methods = [
        NativeMethod {
            name: "y".into(),
            sig: "(I)V".into(),
            fn_ptr: configure_runtime_gate as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_INJECT_DEX").into(),
            sig: "(Ljava/lang/ClassLoader;[Ljava/lang/String;Ljava/lang/String;)Z".into(),
            fn_ptr: f1 as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_EXTRACT_DECRYPT").into(),
            sig: "(Landroid/content/Context;[B)[[B".into(),
            fn_ptr: f2 as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_CHECK_ENV").into(),
            sig: "()I".into(),
            fn_ptr: f3 as *mut c_void,
        },
        NativeMethod {
            name: "s".into(),
            sig: "(Landroid/content/Context;[B)[Ljava/nio/ByteBuffer;".into(),
            fn_ptr: f4 as *mut c_void,
        },
        NativeMethod {
            name: "t".into(),
            sig: "(Landroid/content/Context;[B)Z".into(),
            fn_ptr: f6 as *mut c_void,
        },
        NativeMethod {
            name: "aa".into(),
            sig: "(Landroid/content/Context;[BLjava/lang/String;)I".into(),
            fn_ptr: extract_dex_directory as *mut c_void,
        },
        NativeMethod {
            name: "ab".into(),
            sig: "(Ljava/lang/String;[B)[B".into(),
            fn_ptr: cache_manifest_tag as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_XOP_INTERPRET").into(),
            sig: "(II[Ljava/lang/Object;)Ljava/lang/Object;".into(),
            fn_ptr: f5 as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_DECRYPT_ASSET").into(),
            sig: "([B)[B".into(),
            fn_ptr: f7 as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_NATIVE_SO_KEYS").into(),
            sig: "([B)[Ljava/lang/String;".into(),
            fn_ptr: f8 as *mut c_void,
        },
        NativeMethod {
            name: env!("STUB_METHOD_DECRYPT_SO").into(),
            sig: "(Ljava/lang/String;[B)[B".into(),
            fn_ptr: f9 as *mut c_void,
        },
        NativeMethod {
            name: "z".into(),
            sig: "([BI)[B".into(),
            fn_ptr: f10 as *mut c_void,
        },
    ];
    if env.register_native_methods(&class, &methods).is_err() {
        return jni::sys::JNI_ERR;
    }
    jni::sys::JNI_VERSION_1_6
}

extern "C" fn f8(mut env: JNIEnv, _class: JClass, blob: JByteArray) -> jobjectArray {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    let result = (|| -> Result<jobjectArray, String> {
        let bytes = env
            .convert_byte_array(&blob)
            .map_err(|error| format!("N43: {error}"))?;
        let names = native_so::load_key_table(&bytes)?;
        let string_class = env
            .find_class("java/lang/String")
            .map_err(|error| format!("N44: {error}"))?;
        let array = env
            .new_object_array(names.len() as i32, string_class, JObject::null())
            .map_err(|error| format!("N45: {error}"))?;
        for (index, name) in names.iter().enumerate() {
            let value = env
                .new_string(name)
                .map_err(|error| format!("N46: {error}"))?;
            env.set_object_array_element(&array, index as i32, value)
                .map_err(|error| format!("N47: {error}"))?;
        }
        Ok(array.into_raw())
    })();
    match result {
        Ok(array) => array,
        Err(error) => {
            throw_loader_error(&mut env, "java/io/IOException", "N51", error);
            std::ptr::null_mut()
        }
    }
}

extern "C" fn f9(mut env: JNIEnv, _class: JClass, name: JString, encrypted: JByteArray) -> jobject {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    let result = (|| -> Result<jobject, String> {
        let name: String = env
            .get_string(&name)
            .map_err(|error| format!("N48: {error}"))?
            .into();
        let bytes = env
            .convert_byte_array(&encrypted)
            .map_err(|error| format!("N49: {error}"))?;
        let plain = zeroize::Zeroizing::new(native_so::decrypt_so(&name, &bytes)?);
        env.byte_array_from_slice(&plain)
            .map(|array| array.into_raw() as jobject)
            .map_err(|error| format!("N50: {error}"))
    })();
    match result {
        Ok(array) => array,
        Err(error) => {
            throw_loader_error(&mut env, "java/io/IOException", "N52", error);
            std::ptr::null_mut()
        }
    }
}

extern "C" fn f5(
    mut env: JNIEnv,
    _class: JClass,
    dex_index: jint,
    method_index: jint,
    args: jobjectArray,
) -> jobject {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    unsafe { xop_pvm2::interpret(env.get_raw(), dex_index, method_index, args) }
}

extern "C" fn f10(mut env: JNIEnv, _class: JClass, blob: JByteArray, kind: jint) -> jobject {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    let result = env
        .convert_byte_array(&blob)
        .map_err(|error| format!("read route asset failed: {error}"))
        .and_then(|bytes| route_assets::decrypt(&bytes, kind as u8))
        .and_then(|plain| {
            let plain = zeroize::Zeroizing::new(plain);
            env.byte_array_from_slice(&plain)
                .map(|array| array.into_raw() as jobject)
                .map_err(|error| format!("create route asset plaintext failed: {error}"))
        });
    match result {
        Ok(array) => array,
        Err(error) => {
            throw_loader_error(&mut env, "java/io/IOException", "A11", error);
            std::ptr::null_mut()
        }
    }
}

extern "C" fn f7(mut env: JNIEnv, _class: JClass, chunk: JByteArray) -> jobject {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    let result = env
        .convert_byte_array(&chunk)
        .map_err(|error| format!("read PAS2 chunk failed: {error}"))
        .and_then(|bytes| assets_pas2::decrypt(&bytes))
        .and_then(|plain| {
            let plain = zeroize::Zeroizing::new(plain);
            env.byte_array_from_slice(&plain)
                .map(|array| array.into_raw() as jobject)
                .map_err(|error| format!("create PAS2 plaintext failed: {error}"))
        });
    match result {
        Ok(array) => array,
        Err(error) => {
            throw_loader_error(&mut env, "java/io/IOException", "A10", error);
            std::ptr::null_mut()
        }
    }
}

// 复用加载器的 JNI 注册边界，不向 Java 暴露认证密钥。
extern "C" fn cache_manifest_tag(
    mut env: JNIEnv,
    _class: JClass,
    root: JString,
    manifest: JByteArray,
) -> jobject {
    if !protected_access_allowed(&mut env) {
        return std::ptr::null_mut();
    }
    let result = (|| -> Result<_, String> {
        if env.get_array_length(&manifest).map_err(|_| "N94")? > 1024 * 1024 {
            return Err("N94".into());
        }
        let root: String = env.get_string(&root).map_err(|_| "N94")?.into();
        let bytes = env.convert_byte_array(&manifest).map_err(|_| "N94")?;
        let tag = native_so::cache_tag(&root, &bytes)?;
        env.byte_array_from_slice(&tag)
            .map(|array| array.into_raw() as jobject)
            .map_err(|_| "N94".into())
    })();
    match result {
        Ok(array) => array,
        Err(error) => {
            throw_loader_error(&mut env, "java/lang/SecurityException", "N94", error);
            std::ptr::null_mut()
        }
    }
}

/// 每次进程启动的环境检查入口。
/// 位 0 表示高置信反调试命中（可阻断），位 1 表示高置信 Root 命中，
/// 位 2 表示低置信可疑信号（端口/临时文件/Hook 映射，仅记录不阻断）。
extern "C" fn configure_runtime_gate(mut env: JNIEnv, _class: JClass, policy: jint) {
    if !xop_pvm2::configure_gate(policy) && policy != 0 {
        let _ = env.throw_new("java/lang/SecurityException", "S01");
    }
}

extern "C" fn f3(_env: JNIEnv, _class: JClass) -> jint {
    xop_pvm2::observe_environment(environment_signals())
}

fn environment_signals() -> jint {
    let mut signals = anti_debug::evidence_signals() | root_environment::evidence_signals();
    if signals & (0b111 << 8) != 0 {
        signals |= 1;
    }
    if signals & (0b1111 << 15) != 0 {
        signals |= 2;
    }
    if signals & (0b1111 << 11) != 0 {
        signals |= 4;
    }
    signals
}

/// DEX 注入：通过 JNI 将解密后的 DEX 插入 PathClassLoader，使 app 类优先加载。
/// 成功返回 JNI_TRUE，失败返回 JNI_FALSE（Java 层降级到反射方案）。
extern "C" fn f1(
    mut env: JNIEnv,
    _class: JClass,
    class_loader: JObject,
    dex_paths: jobjectArray,
    opt_dir_path: JString,
) -> jboolean {
    match f1_impl(&mut env, class_loader, dex_paths, opt_dir_path) {
        Ok(()) => JNI_TRUE,
        Err(e) => {
            android_log_warn(&mut env, &loader_error_message("L14", e));
            JNI_FALSE
        }
    }
}

fn f1_impl(
    env: &mut JNIEnv,
    class_loader: JObject,
    dex_paths: jobjectArray,
    opt_dir_path: JString,
) -> Result<(), String> {
    let dex_paths_jarr = unsafe { JObjectArray::from_raw(dex_paths) };

    let base_dcl_class = env
        .find_class("dalvik/system/BaseDexClassLoader")
        .map_err(|e| format!("FindClass BaseDexClassLoader: {}", e))?;
    let path_list_field = env
        .get_field_id(&base_dcl_class, "pathList", "Ldalvik/system/DexPathList;")
        .map_err(|e| format!("GetFieldID pathList: {}", e))?;
    let path_list = env
        .get_field_unchecked(
            &class_loader,
            path_list_field,
            jni::signature::ReturnType::Object,
        )
        .map_err(|e| format!("GetObjectField pathList: {}", e))?
        .l()
        .map_err(|e| format!("pathList 不是对象: {}", e))?;

    let dex_path_list_class = env
        .find_class("dalvik/system/DexPathList")
        .map_err(|e| format!("FindClass DexPathList: {}", e))?;
    let dex_elements_field = env
        .get_field_id(
            &dex_path_list_class,
            "dexElements",
            "[Ldalvik/system/DexPathList$Element;",
        )
        .map_err(|e| format!("GetFieldID dexElements: {}", e))?;

    let old_elements_obj = env
        .get_field_unchecked(
            &path_list,
            dex_elements_field,
            jni::signature::ReturnType::Array,
        )
        .map_err(|e| format!("GetObjectField dexElements(before): {}", e))?
        .l()
        .map_err(|e| format!("dexElements 不是对象: {}", e))?;
    let old_len = env
        .get_array_length(unsafe { &JObjectArray::from_raw(old_elements_obj.as_raw()) })
        .map_err(|e| format!("GetArrayLength dexElements: {}", e))? as usize;

    let opt_dir_str: String = env
        .get_string(&opt_dir_path)
        .map_err(|e| format!("GetString optDirPath: {}", e))?
        .into();
    let opt_dir_obj: JObject = if opt_dir_str.is_empty() {
        JObject::null()
    } else {
        let file_class = env
            .find_class("java/io/File")
            .map_err(|e| format!("FindClass File: {}", e))?;
        let path_jstr = env
            .new_string(&opt_dir_str)
            .map_err(|e| format!("NewString optDirPath: {}", e))?;
        env.new_object(
            &file_class,
            "(Ljava/lang/String;)V",
            &[JValue::Object(&path_jstr)],
        )
        .map_err(|e| format!("new File(optDirPath): {}", e))?
    };

    let path_count = env
        .get_array_length(&dex_paths_jarr)
        .map_err(|e| format!("GetArrayLength dexPaths: {}", e))?;
    if path_count > 0 {
        let separator = env
            .get_static_field("java/io/File", "pathSeparator", "Ljava/lang/String;")
            .and_then(|value| value.l())
            .map_err(|e| format!("GetStaticField pathSeparator: {e}"))?;
        let paths = env
            .call_static_method(
                "android/text/TextUtils",
                "join",
                "(Ljava/lang/CharSequence;[Ljava/lang/Object;)Ljava/lang/String;",
                &[JValue::Object(&separator), JValue::Object(&dex_paths_jarr)],
            )
            .and_then(|value| value.l())
            .map_err(|e| format!("Join dexPaths: {e}"))?;
        env.call_method(
            &path_list,
            "addDexPath",
            "(Ljava/lang/String;Ljava/io/File;)V",
            &[JValue::Object(&paths), JValue::Object(&opt_dir_obj)],
        )
        .map_err(|e| format!("CallMethod addDexPath: {e}"))?;
        if env.exception_check().unwrap_or(false) {
            env.exception_clear().ok();
            return Err("addDexPath 抛出 Java 异常".into());
        }
    }

    let new_elements_obj = env
        .get_field_unchecked(
            &path_list,
            dex_elements_field,
            jni::signature::ReturnType::Array,
        )
        .map_err(|e| format!("GetObjectField dexElements(after): {}", e))?
        .l()
        .map_err(|e| format!("dexElements(after) 不是对象: {}", e))?;
    let new_elements_jarr = unsafe { JObjectArray::from_raw(new_elements_obj.as_raw()) };
    let new_len =
        env.get_array_length(&new_elements_jarr)
            .map_err(|e| format!("GetArrayLength dexElements(after): {}", e))? as usize;
    let injected = new_len.saturating_sub(old_len);

    if injected > 0 {
        let element_class = env
            .find_class("dalvik/system/DexPathList$Element")
            .map_err(|e| format!("FindClass Element: {}", e))?;
        let reordered = env
            .new_object_array(new_len as i32, &element_class, JObject::null())
            .map_err(|e| format!("NewObjectArray reordered: {}", e))?;
        let reordered_jarr = unsafe { JObjectArray::from_raw(reordered.as_raw()) };

        for i in 0..injected {
            let elem = env
                .get_object_array_element(&new_elements_jarr, (old_len + i) as i32)
                .map_err(|e| format!("GetElement new[{}]: {}", old_len + i, e))?;
            env.set_object_array_element(&reordered_jarr, i as i32, &elem)
                .map_err(|e| format!("SetElement reordered[{}]: {}", i, e))?;
        }
        for i in 0..old_len {
            let elem = env
                .get_object_array_element(&new_elements_jarr, i as i32)
                .map_err(|e| format!("GetElement old[{}]: {}", i, e))?;
            env.set_object_array_element(&reordered_jarr, (injected + i) as i32, &elem)
                .map_err(|e| format!("SetElement reordered[{}]: {}", injected + i, e))?;
        }

        env.set_field_unchecked(&path_list, dex_elements_field, JValue::Object(&reordered))
            .map_err(|e| format!("SetObjectField dexElements: {}", e))?;

        if let Err(error) = cache_dex_verification(env, &class_loader, &path_list) {
            // 可选缓存失败不影响原 DEX 校验；清理本次调用的异常，避免污染后续业务。
            env.exception_clear().ok();
            android_log_warn(env, &loader_error_message("L19", error));
        }
    }

    Ok(())
}

fn cache_dex_verification(
    env: &mut JNIEnv,
    loader: &JObject,
    path_list: &JObject,
) -> Result<(), String> {
    let sdk = env
        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
        .and_then(|value| value.i())
        .map_err(|error| error.to_string())?;
    if sdk < 29 {
        return Ok(());
    }
    let loader_class = env
        .get_object_class(loader)
        .map_err(|error| error.to_string())?;
    let name = env
        .call_method(loader_class, "getName", "()Ljava/lang/String;", &[])
        .and_then(|value| value.l())
        .map_err(|error| error.to_string())?;
    let name: String = env
        .get_string(&JString::from(name))
        .map_err(|error| error.to_string())?
        .into();
    // 不提前调用第三方加载器可能重写的上报方法。
    if !matches!(
        name.as_str(),
        "dalvik.system.PathClassLoader"
            | "dalvik.system.DexClassLoader"
            | "dalvik.system.BaseDexClassLoader"
    ) {
        return Ok(());
    }
    let vm = env.get_java_vm().map_err(|error| error.to_string())?;
    let loader = env
        .new_global_ref(loader)
        .map_err(|error| error.to_string())?;
    let path_list = env
        .new_global_ref(path_list)
        .map_err(|error| error.to_string())?;
    // ponytail: ART 私有入口仅作可选加速；系统不支持则保留原路径，未来有公开接口再替换。
    // JNI 工作线程只调用系统校验/上报，不设置全局隐藏 API 豁免或关闭字节码校验。
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("shellsmith-dex-cache".to_string())
            .spawn_scoped(scope, || {
                let mut attached = vm
                    .attach_current_thread()
                    .map_err(|error| error.to_string())?;
                let verification = attached.call_method(
                    path_list.as_obj(),
                    "maybeRunBackgroundVerification",
                    "(Ljava/lang/ClassLoader;)V",
                    &[JValue::Object(loader.as_obj())],
                );
                if verification.is_err() {
                    attached.exception_clear().ok();
                }
                let report =
                    attached.call_method(loader.as_obj(), "reportClassLoaderChain", "()V", &[]);
                if report.is_err() {
                    attached.exception_clear().ok();
                }
                verification
                    .and(report)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            })
            .map_err(|error| error.to_string())?
            .join()
            .map_err(|_| "ART 缓存工作线程异常".to_string())?
    })
}

/// 通过 JNI 获取当前 APK 证书的 SHA-256 指纹（大写 hex，64 字符）。
/// ctx 由调用方（attachBaseContext 阶段）直接传入，规避 ActivityThread.currentApplication()
/// 在 Application 初始化阶段返回 null 的问题。
fn jni_get_actual_signature(env: &mut JNIEnv, ctx: &JObject) -> Result<String, String> {
    let bin_loader_class = env
        .find_class(env!("STUB_BINLOADER_CLASS"))
        .map_err(|e| format!("e1: {}", e))?; // FindClass 失败
    let sig_jstr = env
        .call_static_method(
            &bin_loader_class,
            env!("STUB_METHOD_GET_SIG"),
            "(Landroid/content/Context;)Ljava/lang/String;",
            &[JValue::Object(ctx)],
        )
        .map_err(|e| format!("e2: {}", e))? // 调用签名获取方法失败
        .l()
        .map_err(|e| format!("e2t: {}", e))?; // 返回值类型错误
    if sig_jstr.is_null() {
        return Err("e2n".to_string()); // 签名获取返回 null
    }

    let sig_jstring = unsafe { JString::from_raw(sig_jstr.into_raw()) };
    let sig: String = env
        .get_string(&sig_jstring)
        .map_err(|e| format!("GetString signature: {}", e))?
        .into();
    Ok(sig)
}

fn timing_safe_eq(a: &[u8], b: &[u8]) -> bool {
    let len_ok = a.len() == b.len();
    let cmp_len = a.len().max(b.len());
    let mut diff: u8 = if len_ok { 0 } else { 1 };
    for i in 0..cmp_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

fn android_log_warn(env: &mut JNIEnv, msg: &str) {
    android_log(env, "w", msg);
}

fn android_log(env: &mut JNIEnv, method: &str, msg: &str) {
    let Ok(log_cls) = env.find_class("android/util/Log") else {
        return;
    };
    let Ok(tag) = env.new_string("ax") else {
        return;
    };
    let Ok(jmsg) = env.new_string(msg) else {
        return;
    };
    let _ = env.call_static_method(
        &log_cls,
        method,
        "(Ljava/lang/String;Ljava/lang/String;)I",
        &[JValue::Object(&tag), JValue::Object(&jmsg)],
    );
}

/// DEX 解密：从 classes.dex 末尾提取 MSHD payload，解密解压后返回各 DEX 字节数组。
/// ctx 用于在 Native 层获取当前证书指纹，参与密钥派生与签名校验。
extern "C" fn f2(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
    dex_data: JByteArray,
) -> jobjectArray {
    let mut decoded = match decrypt_dex_files(&mut env, &ctx, &dex_data) {
        Ok(files) => files,
        Err(e) => {
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L10", e);
            return std::ptr::null_mut();
        }
    };

    let byte_array_class = match env.find_class("[B") {
        Ok(cls) => cls,
        Err(e) => {
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L12", e);
            return std::ptr::null_mut();
        }
    };

    let dex_count = match i32::try_from(decoded.dex_files.len()) {
        Ok(n) => n,
        Err(_) => {
            throw_loader_error(
                &mut env,
                "java/lang/RuntimeException",
                "L12",
                "DEX 数量超过 i32 上限",
            );
            return std::ptr::null_mut();
        }
    };
    let result_array = match env.new_object_array(dex_count, &byte_array_class, JObject::null()) {
        Ok(arr) => arr,
        Err(e) => {
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L12", e);
            return std::ptr::null_mut();
        }
    };

    for (i, raw) in decoded.dex_files.iter_mut().enumerate() {
        // 已移交的副本逐个清理；失败时未移交部分仍由 decoded 负责清理。
        let dex_data = zeroize::Zeroizing::new(std::mem::take(raw));
        let byte_array = match env.byte_array_from_slice(&dex_data) {
            Ok(arr) => arr,
            Err(e) => {
                throw_loader_error(&mut env, "java/lang/RuntimeException", "L12", e);
                return std::ptr::null_mut();
            }
        };
        if let Err(e) = env.set_object_array_element(&result_array, i as i32, byte_array) {
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L12", e);
            return std::ptr::null_mut();
        }
    }

    result_array.into_raw()
}

/// 缓存命中也须重建进程级 PVM2 状态；BYOS 无 PVM2 时同样重新取钥并认证载荷。
extern "C" fn f6(mut env: JNIEnv, _class: JClass, ctx: JObject, dex_data: JByteArray) -> jboolean {
    let result = (|| -> Result<(), String> {
        if !protected_access_allowed(&mut env) {
            return Err("S01".into());
        }
        let mut dex_bytes = zeroize::Zeroizing::new(
            env.convert_byte_array(&dex_data)
                .map_err(|e| format!("读取 dex_data 失败: {e}"))?,
        );
        let payload = bin_loader::extract_from_dex_tail(&dex_bytes)
            .map_err(|e| format!("提取 MSHD payload 失败: {e}"))?;
        let offset = dex_bytes.len() - payload.len();
        let payload = &mut dex_bytes[offset..];
        let actual_signature =
            jni_get_actual_signature(&mut env, &ctx).map_err(|e| format!("e3: {e}"))?;
        let (expected_signature, xop, assets_key, native_so_key, route_assets_key) =
            bin_loader::parse_xop_pvm2_payload_with_fetch(
                payload,
                actual_signature.as_bytes(),
                |url, token, cert| jni_fetch_remote_ikm(&mut env, &ctx, url, token, cert),
            )?;
        if !expected_signature.is_empty()
            && !timing_safe_eq(actual_signature.as_bytes(), expected_signature.as_bytes())
        {
            return Err("e4".to_string());
        }
        if xop.is_none() && payload.get(4..8) != Some(7u32.to_le_bytes().as_slice()) {
            return Err("缺少 PVM2 载荷".to_string());
        }
        assets_pas2::initialize(*assets_key)?;
        native_so::initialize_wrap_key(*native_so_key)?;
        route_assets::initialize(*route_assets_key)?;
        if let Some((code, mut key)) = xop {
            xop_pvm2::initialize(&code, &mut key)?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => JNI_TRUE,
        Err(error) => {
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L11", error);
            JNI_FALSE
        }
    }
}

/// 内部原型：解密后直接填充由 Java 管理生命周期的直接缓冲区。
extern "C" fn f4(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
    dex_data: JByteArray,
) -> jobjectArray {
    let mut buffers = Vec::new();
    let result = (|| -> Result<jobjectArray, String> {
        let buffer_class = env
            .find_class("java/nio/ByteBuffer")
            .map_err(|e| e.to_string())?;
        decrypt_dex_with_sink(&mut env, &ctx, &dex_data, |env, _, dex| {
            let object = env
                .call_static_method(
                    &buffer_class,
                    "allocateDirect",
                    "(I)Ljava/nio/ByteBuffer;",
                    &[JValue::Int(
                        i32::try_from(dex.len()).map_err(|_| "DEX 超过直接缓冲区上限")?,
                    )],
                )
                .and_then(|value| value.l())
                .map_err(|e| e.to_string())?;
            let buffer = JByteBuffer::from(object);
            let address = env
                .get_direct_buffer_address(&buffer)
                .map_err(|e| e.to_string())?;
            unsafe { std::ptr::copy_nonoverlapping(dex.as_ptr(), address, dex.len()) };
            buffers.push((buffer, address, dex.len()));
            Ok(())
        })?;
        let array = env
            .new_object_array(buffers.len() as i32, &buffer_class, JObject::null())
            .map_err(|e| e.to_string())?;
        for (index, (buffer, _, _)) in buffers.iter().enumerate() {
            env.set_object_array_element(&array, index as i32, buffer)
                .map_err(|e| e.to_string())?;
        }
        Ok(array.into_raw())
    })();
    match result {
        Ok(array) => array,
        Err(error) => {
            // 局部 JNI 引用仍持有缓冲；失败时擦除已经移交的临时明文，不等待 GC。
            for (_, address, length) in &buffers {
                unsafe { std::ptr::write_bytes(*address, 0, *length) };
            }
            throw_loader_error(&mut env, "java/lang/RuntimeException", "L13", error);
            std::ptr::null_mut()
        }
    }
}

/// 文件路径只保留一个解压后的 DEX，不建立整批 Java byte[][]。
extern "C" fn extract_dex_directory(
    mut env: JNIEnv,
    _class: JClass,
    ctx: JObject,
    dex_data: JByteArray,
    directory: JString,
) -> jint {
    let result = (|| -> Result<jint, String> {
        use std::io::Write;
        let directory: String = env
            .get_string(&directory)
            .map_err(|e| e.to_string())?
            .into();
        let root = std::path::Path::new(&directory);
        if !std::fs::symlink_metadata(root)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_dir()
        {
            return Err("DEX 临时目录无效".into());
        }
        let mut count = 0;
        decrypt_dex_with_sink(&mut env, &ctx, &dex_data, |_, index, bytes| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o400);
            }
            let mut file = options
                .open(root.join(format!("c{}.dex", index + 1)))
                .map_err(|e| e.to_string())?;
            let mut permissions = file.metadata().map_err(|e| e.to_string())?.permissions();
            permissions.set_readonly(true);
            file.set_permissions(permissions)
                .map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            count += 1;
            Ok(())
        })?;
        Ok(count)
    })();
    match result {
        Ok(count) => count,
        Err(error) => {
            throw_loader_error(&mut env, "java/io/IOException", "L14", error);
            -1
        }
    }
}

fn decrypt_dex_files(
    env: &mut JNIEnv,
    ctx: &JObject,
    dex_data: &JByteArray,
) -> Result<bin_loader::DecodedPayload, String> {
    let mut files = zeroize::Zeroizing::new(Vec::new());
    let mut decoded = decrypt_dex_with_sink(env, ctx, dex_data, |_, _, bytes| {
        files.push(bytes.to_vec());
        Ok(())
    })?;
    decoded.dex_files = files;
    Ok(decoded)
}

fn decrypt_dex_with_sink<'local>(
    env: &mut JNIEnv<'local>,
    ctx: &JObject,
    dex_data: &JByteArray,
    mut visit: impl FnMut(&mut JNIEnv<'local>, usize, &[u8]) -> Result<(), String>,
) -> Result<bin_loader::DecodedPayload, String> {
    // DEX 两种输出都即时复查，并联动单向阻断和密钥清理，不只拒绝本次请求。
    xop_pvm2::observe_environment(environment_signals());
    if !protected_access_allowed(env) {
        return Err("S01".into());
    }
    let mut dex_bytes = zeroize::Zeroizing::new(
        env.convert_byte_array(dex_data)
            .map_err(|e| format!("读取 dex_data 失败: {e}"))?,
    );
    let payload = bin_loader::extract_from_dex_tail(&dex_bytes)
        .map_err(|e| format!("提取 MSHD payload 失败: {e}"))?;
    let offset = dex_bytes.len() - payload.len();
    let payload = &mut dex_bytes[offset..];
    let actual_signature = jni_get_actual_signature(env, ctx).map_err(|e| format!("e3: {e}"))?;
    // 取钥在认证头解析时完成，DEX sink 随后执行；RefCell 保证两者不会重叠借用 JNI。
    let jni = std::cell::RefCell::new(&mut *env);
    let mut decoded = bin_loader::visit_payload_with_fetch(
        payload,
        actual_signature.as_bytes(),
        |url, token, cert| jni_fetch_remote_ikm(&mut jni.borrow_mut(), ctx, url, token, cert),
        true,
        |index, bytes| visit(&mut jni.borrow_mut(), index, bytes),
    )
    .map_err(|e| format!("解密解压失败: {e}"))?;
    if !decoded.expected_signature.is_empty()
        && !timing_safe_eq(
            actual_signature.as_bytes(),
            decoded.expected_signature.as_bytes(),
        )
    {
        android_log_warn(env, "sg");
        return Err("e4".to_string());
    }
    if let Some((code, key)) = decoded.xop_pvm2.as_mut() {
        xop_pvm2::initialize(code, key)?;
    }
    assets_pas2::initialize(*decoded.assets_pas2_key)?;
    native_so::initialize_wrap_key(*decoded.native_so_key)?;
    route_assets::initialize(*decoded.route_assets_key)?;
    Ok(decoded)
}

// 新的解密请求与 PVM2 共享单向门禁；已交给业务的数据不在此处撤回。
fn protected_access_allowed(env: &mut JNIEnv) -> bool {
    let allowed = xop_pvm2::method_allowed();
    if !allowed {
        throw_loader_error(env, "java/lang/SecurityException", "S01", "保护访问已阻断");
    }
    allowed
}

// 两种解密入口和缓存入口共用回调；Java 仅在工作线程中访问网络。
fn jni_fetch_remote_ikm(
    env: &mut JNIEnv,
    ctx: &JObject,
    url: &str,
    token: &str,
    cert: &str,
) -> Result<Vec<u8>, String> {
    let url = env.new_string(url).map_err(|_| "K01")?;
    let token = env.new_string(token).map_err(|_| "K01")?;
    let cert = env.new_string(cert).map_err(|_| "K01")?;
    let value = env
        .call_static_method(
            env!("STUB_BINLOADER_CLASS"),
            "fetchRemoteIkm",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[B",
            &[
                JValue::Object(ctx),
                JValue::Object(&url),
                JValue::Object(&token),
                JValue::Object(&cert),
            ],
        )
        .and_then(|v| v.l())
        .map_err(|_| "K01")?;
    if value.is_null() {
        return Err("K01".into());
    }
    let array = JByteArray::from(value);
    let mut key = zeroize::Zeroizing::new(env.convert_byte_array(&array).map_err(|_| "K01")?);
    // JNI 拷贝后清除 Java 返回数组；不缓存、不写磁盘。
    let zeros = [0i8; 32];
    for offset in (0..key.len()).step_by(zeros.len()) {
        env.set_byte_array_region(
            &array,
            offset as i32,
            &zeros[..(key.len() - offset).min(zeros.len())],
        )
        .map_err(|_| "K01")?;
    }
    if key.len() != 32 {
        return Err("K01".into());
    }
    Ok(std::mem::take(&mut *key))
}
