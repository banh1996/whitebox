//! C/C++ bindings for whitebox client. Link with libe2esdk (cdylib).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

use crate::whitebox::sync_client::WhiteboxClientSync;

/// Opaque handle. Null on error.
/// Free with whitebox_client_free.
#[no_mangle]
pub unsafe extern "C" fn whitebox_client_connect(
    host: *const c_char,
    keyin: *const c_char,
) -> *mut WhiteboxClientSync {
    if host.is_null() || keyin.is_null() {
        return ptr::null_mut();
    }
    let host = match CStr::from_ptr(host).to_str() {
        Ok(s) => s,
        Err(_) => return ptr::null_mut(),
    };
    let keyin = match CStr::from_ptr(keyin).to_str() {
        Ok(s) => s,
        Err(_) => return ptr::null_mut(),
    };
    match WhiteboxClientSync::connect(host, keyin) {
        Ok(c) => Box::into_raw(Box::new(c)),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_free(handle: *mut WhiteboxClientSync) {
    if !handle.is_null() {
        let _ = Box::from_raw(handle);
    }
}

/// Returns 0 on success, -1 on error. key_id_out: caller must free with whitebox_client_free_string.
#[no_mangle]
pub unsafe extern "C" fn whitebox_client_create_key(
    handle: *mut WhiteboxClientSync,
    key_type: *const c_char,
    key_id_out: *mut *mut c_char,
) -> c_int {
    if handle.is_null() || key_type.is_null() || key_id_out.is_null() {
        return -1;
    }
    let key_type = match CStr::from_ptr(key_type).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let client = &*handle;
    match client.create_key(key_type, None) {
        Ok(id) => {
            let c_str = match CString::new(id) {
                Ok(s) => s,
                Err(_) => return -1,
            };
            *key_id_out = c_str.into_raw();
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_free_string(s: *mut c_char) {
    if !s.is_null() {
        let _ = CString::from_raw(s);
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_delete_key(
    handle: *mut WhiteboxClientSync,
    key_id: *const c_char,
) -> c_int {
    if handle.is_null() || key_id.is_null() {
        return -1;
    }
    let key_id = match CStr::from_ptr(key_id).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let client = &*handle;
    client.delete_key(key_id).map(|_| 0).unwrap_or(-1)
}

/// plaintext_len and ciphertext are input; ciphertext_len is output (required size). Returns 0 on success.
#[no_mangle]
pub unsafe extern "C" fn whitebox_client_encrypt(
    handle: *mut WhiteboxClientSync,
    key_id: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    ciphertext: *mut u8,
    ciphertext_len: *mut usize,
) -> c_int {
    if handle.is_null() || key_id.is_null() || plaintext.is_null() || ciphertext_len.is_null() {
        return -1;
    }
    let key_id = match CStr::from_ptr(key_id).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let pt = std::slice::from_raw_parts(plaintext, plaintext_len);
    let client = &*handle;
    match client.encrypt(key_id, pt) {
        Ok(ct) => {
            if !ciphertext.is_null() && *ciphertext_len >= ct.len() {
                std::ptr::copy_nonoverlapping(ct.as_ptr(), ciphertext, ct.len());
            }
            *ciphertext_len = ct.len();
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_decrypt(
    handle: *mut WhiteboxClientSync,
    key_id: *const c_char,
    ciphertext: *const u8,
    ciphertext_len: usize,
    plaintext: *mut u8,
    plaintext_len: *mut usize,
) -> c_int {
    if handle.is_null() || key_id.is_null() || ciphertext.is_null() || plaintext_len.is_null() {
        return -1;
    }
    let key_id = match CStr::from_ptr(key_id).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let ct = std::slice::from_raw_parts(ciphertext, ciphertext_len);
    let client = &*handle;
    match client.decrypt(key_id, ct) {
        Ok(pt) => {
            if !plaintext.is_null() && *plaintext_len >= pt.len() {
                std::ptr::copy_nonoverlapping(pt.as_ptr(), plaintext, pt.len());
            }
            *plaintext_len = pt.len();
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_sign(
    handle: *mut WhiteboxClientSync,
    key_id: *const c_char,
    data: *const u8,
    data_len: usize,
    signature: *mut u8,
    signature_len: *mut usize,
) -> c_int {
    if handle.is_null() || key_id.is_null() || data.is_null() || signature_len.is_null() {
        return -1;
    }
    let key_id = match CStr::from_ptr(key_id).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let d = std::slice::from_raw_parts(data, data_len);
    let client = &*handle;
    match client.sign(key_id, d) {
        Ok(sig) => {
            if !signature.is_null() && *signature_len >= sig.len() {
                std::ptr::copy_nonoverlapping(sig.as_ptr(), signature, sig.len());
            }
            *signature_len = sig.len();
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_verify(
    handle: *mut WhiteboxClientSync,
    key_id: *const c_char,
    data: *const u8,
    data_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    if handle.is_null() || key_id.is_null() || data.is_null() || signature.is_null() {
        return -1;
    }
    let key_id = match CStr::from_ptr(key_id).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let d = std::slice::from_raw_parts(data, data_len);
    let sig = std::slice::from_raw_parts(signature, signature_len);
    let client = &*handle;
    client.verify(key_id, d, sig).map(|v| if v { 1 } else { 0 }).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn whitebox_client_end_session(handle: *mut WhiteboxClientSync) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let client = &*handle;
    client.end_session().map(|_| 0).unwrap_or(-1)
}
