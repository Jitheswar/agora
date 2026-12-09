//! C ABI over [agora_client::api::Session]. Three calls and a free:
//!
//! - agora_session_new(config_json, &err) -> AgoraSession* (NULL on error; err must be freed)
//! - agora_call(session, request_json) -> char* JSON {"ok":...} | {"error":"..."}
//! - agora_string_free(char*)
//! - agora_session_free(AgoraSession*)
//!
//! All strings are UTF-8, NUL-terminated, owned by the caller after return and
//! released with agora_string_free. Panics never cross the boundary. Calls block:
//! run them off the UI thread. See include/agora.h and docs/MOBILE.md.
use agora_client::api::Session;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub struct AgoraSession(Session);

fn out(s: String) -> *mut c_char {
    // Interior NULs cannot occur in serde_json output, but be safe.
    CString::new(s.replace('\0', "")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

unsafe fn input<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() { return None; }
    CStr::from_ptr(p).to_str().ok()
}

/// # Safety
/// config_json must be NULL or a valid NUL-terminated string; err NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn agora_session_new(config_json: *const c_char, err: *mut *mut c_char) -> *mut AgoraSession {
    let r = catch_unwind(AssertUnwindSafe(|| match input(config_json) {
        Some(c) => Session::new(c),
        None => Err("config must be UTF-8 JSON".into()),
    }));
    let r = r.unwrap_or_else(|_| Err("internal error".into()));
    match r {
        Ok(s) => Box::into_raw(Box::new(AgoraSession(s))),
        Err(m) => { if !err.is_null() { *err = out(m); } std::ptr::null_mut() }
    }
}

/// # Safety
/// session must come from agora_session_new; request_json a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn agora_call(session: *mut AgoraSession, request_json: *const c_char) -> *mut c_char {
    if session.is_null() { return out(r#"{"error":"no session"}"#.into()); }
    let s = &*session;
    let Some(req) = input(request_json) else { return out(r#"{"error":"request must be UTF-8 JSON"}"#.into()) };
    let r = catch_unwind(AssertUnwindSafe(|| s.0.call(req))).unwrap_or_else(|_| r#"{"error":"internal error"}"#.into());
    out(r)
}

/// # Safety
/// p must be NULL or a string returned by this library, freed once.
#[no_mangle]
pub unsafe extern "C" fn agora_string_free(p: *mut c_char) {
    if !p.is_null() { drop(CString::from_raw(p)); }
}

/// # Safety
/// session must be NULL or from agora_session_new, freed once. Saves the store.
#[no_mangle]
pub unsafe extern "C" fn agora_session_free(session: *mut AgoraSession) {
    if session.is_null() { return; }
    let s = Box::from_raw(session);
    let _ = catch_unwind(AssertUnwindSafe(|| { let _ = s.0.call(r#"{"op":"lock"}"#); drop(s); }));
}

#[cfg(test)]
mod tests {
    use super::*;
    unsafe fn take(p: *mut c_char) -> String { let s = CStr::from_ptr(p).to_str().unwrap().to_string(); agora_string_free(p); s }
    #[test]
    fn c_abi_roundtrip() {
        unsafe {
            let d = tempfile::tempdir().unwrap();
            let mut err = std::ptr::null_mut();
            assert!(agora_session_new(c"{\"store\":1}".as_ptr(), &mut err).is_null());
            assert!(take(err).contains("invalid type"));
            assert!(agora_session_new(std::ptr::null(), std::ptr::null_mut()).is_null());
            let cfg = CString::new(serde_json::json!({ "store": d.path().join("s.store"), "network": "loopback" }).to_string()).unwrap();
            let s = agora_session_new(cfg.as_ptr(), &mut err);
            assert!(!s.is_null());
            assert!(take(agora_call(s, c"{\"op\":\"create\",\"pass\":\"long enough pass\"}".as_ptr())).contains("pubkey"));
            let v: serde_json::Value = serde_json::from_str(&take(agora_call(s, c"{\"op\":\"personas\"}".as_ptr()))).unwrap();
            assert_eq!(v["ok"][0]["index"], 0);
            assert!(take(agora_call(s, std::ptr::null())).contains("error"));
            assert!(take(agora_call(std::ptr::null_mut(), c"{}".as_ptr())).contains("no session"));
            let bad = [0xffu8, 0];
            assert!(take(agora_call(s, bad.as_ptr() as *const c_char)).contains("UTF-8"));
            agora_session_free(s);
            agora_string_free(std::ptr::null_mut());
        }
    }
}
