use std::sync::Mutex;
use zeroize::Zeroizing;

static KEY: Mutex<Option<Zeroizing<[u8; 16]>>> = Mutex::new(None);

extern "C" {
    fn mocika_pas1_decrypt(
        key: *const u8,
        key_len: usize,
        data: *const u8,
        data_len: usize,
        output: *mut u8,
        output_len: usize,
    ) -> bool;
}

pub fn initialize(key: [u8; 16]) -> Result<(), String> {
    let key = Zeroizing::new(key);
    let mut state = KEY
        .lock()
        .map_err(|_| "PAS2 key state poisoned".to_string())?;
    if super::xop_pvm2::is_blocked() {
        return Err("S01".into());
    }
    *state = Some(key);
    Ok(())
}

pub fn clear() {
    KEY.lock().unwrap_or_else(|error| error.into_inner()).take();
}

pub fn decrypt(chunk: &[u8]) -> Result<Vec<u8>, String> {
    if chunk.len() < 4 + 12 + 16 || &chunk[..4] != b"PAS1" {
        return Err("invalid PAS1 chunk".to_string());
    }
    let output_len = chunk.len() - 4 - 12 - 16;
    let key = KEY
        .lock()
        .map_err(|_| "PAS2 key state poisoned".to_string())?
        .as_ref()
        .cloned()
        .ok_or_else(|| "PAS2 key is not initialized".to_string())?;
    let mut output = vec![0u8; output_len];
    let ok = unsafe {
        mocika_pas1_decrypt(
            key.as_ptr(),
            key.len(),
            chunk.as_ptr(),
            chunk.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    };
    if ok {
        Ok(output)
    } else {
        Err("PAS2 chunk authentication failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 清理资源密钥但保留在途自清理副本() {
        initialize([0xa5; 16]).unwrap();
        let snapshot = KEY.lock().unwrap().as_ref().unwrap().clone();
        fn wipes_on_drop(_: &impl zeroize::ZeroizeOnDrop) {}
        wipes_on_drop(&snapshot);
        clear();
        clear();
        assert!(KEY.lock().unwrap().is_none());
        assert_eq!(*snapshot, [0xa5; 16]);
    }
}
