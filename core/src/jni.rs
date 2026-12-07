//! גשר JNI מינימלי (בלי crate חיצוני).
//!
//! קריאות חזרה ל-Kotlin מאותו thread שקרא ל-run: protect(I)Z ו-uidOf(IIIZJJJJ)I.
//! קריאות פנימה (מכל thread): setPolicy(String), setNetwork(int, boolean), stop().
//!
//! אינדקסי טבלת הפונקציות לפי מפרט JNI:
//!   17 ExceptionClear, 31 GetObjectClass, 33 GetMethodID, 39 CallBooleanMethodA,
//!   51 CallIntMethodA, 169 GetStringUTFChars, 170 ReleaseStringUTFChars.
//! הקוד הזה לא נבדק מול JVM אמיתי בסביבה שבה נכתב; ראה README.

use crate::engine::{Engine, Flow, Host};
use crate::policy::{Policy, Shared};
use std::ffi::CStr;
use std::net::IpAddr;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};

type Env = *mut *const *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
union JValue {
    z: u8,
    i: i32,
    j: i64,
    l: *mut c_void,
}

static STOP_FD: AtomicI32 = AtomicI32::new(-1);
static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

fn shared() -> &'static Arc<Shared> {
    SHARED.get_or_init(Shared::new)
}

unsafe fn fnptr(env: Env, idx: usize) -> *const c_void {
    *(*env).add(idx)
}

struct JHost {
    env: Env,
    obj: *mut c_void,
    m_protect: *mut c_void,
    m_uid: *mut c_void,
}

impl JHost {
    unsafe fn clear_exc(&self) {
        type ExcClear = unsafe extern "C" fn(Env);
        let clear: ExcClear = std::mem::transmute(fnptr(self.env, 17));
        clear(self.env);
    }

    unsafe fn call_bool(&self, mid: *mut c_void, args: &[JValue]) -> bool {
        type CallA = unsafe extern "C" fn(Env, *mut c_void, *mut c_void, *const JValue) -> u8;
        let call: CallA = std::mem::transmute(fnptr(self.env, 39));
        let r = call(self.env, self.obj, mid, args.as_ptr());
        self.clear_exc();
        r != 0
    }

    unsafe fn call_int(&self, mid: *mut c_void, args: &[JValue]) -> i32 {
        type CallA = unsafe extern "C" fn(Env, *mut c_void, *mut c_void, *const JValue) -> i32;
        let call: CallA = std::mem::transmute(fnptr(self.env, 51));
        let r = call(self.env, self.obj, mid, args.as_ptr());
        self.clear_exc();
        r
    }
}

fn split(ip: IpAddr) -> (i64, i64, bool) {
    match ip {
        IpAddr::V4(a) => (0, u32::from(a) as i64, false),
        IpAddr::V6(a) => {
            let v = u128::from(a);
            ((v >> 64) as u64 as i64, v as u64 as i64, true)
        }
    }
}

impl Host for JHost {
    fn protect(&mut self, fd: i32) -> bool {
        let mut a = JValue { j: 0 };
        a.i = fd;
        unsafe { self.call_bool(self.m_protect, &[a]) }
    }

    fn uid_of(&mut self, f: &Flow) -> i32 {
        let (sh, sl, v6) = split(f.src);
        let (dh, dl, _) = split(f.dst);
        let mut args = [JValue { j: 0 }; 8];
        args[0].i = f.proto as i32;
        args[1].i = f.sport as i32;
        args[2].i = f.dport as i32;
        args[3].z = v6 as u8;
        args[4].j = sh;
        args[5].j = sl;
        args[6].j = dh;
        args[7].j = dl;
        // בכשל (חריגה ב-Kotlin) מחזירים -1: ה-uid לא ידוע, והמדיניות קובעת (ברירת המחדל).
        unsafe { self.call_int(self.m_uid, &args) }
    }
}

/// Kotlin: external fun run(service: FirewallVpnService, tunFd: Int, mtu: Int): Int
#[no_mangle]
pub extern "system" fn Java_com_example_firewall_NativeCore_run(
    env: Env,
    _this: *mut c_void,
    service: *mut c_void,
    tun_fd: c_int,
    mtu: c_int,
) -> c_int {
    let res = std::panic::catch_unwind(|| unsafe {
        type GetClass = unsafe extern "C" fn(Env, *mut c_void) -> *mut c_void;
        type GetMethod =
            unsafe extern "C" fn(Env, *mut c_void, *const c_char, *const c_char) -> *mut c_void;
        let get_class: GetClass = std::mem::transmute(fnptr(env, 31));
        let get_method: GetMethod = std::mem::transmute(fnptr(env, 33));
        let cls = get_class(env, service);
        let m_protect = get_method(env, cls, c"protect".as_ptr(), c"(I)Z".as_ptr());
        let m_uid = get_method(env, cls, c"uidOf".as_ptr(), c"(IIIZJJJJ)I".as_ptr());
        if m_protect.is_null() || m_uid.is_null() {
            return -2;
        }
        let host = JHost { env, obj: service, m_protect, m_uid };
        let mut engine = match Engine::new(host, tun_fd, mtu as usize, shared().clone()) {
            Some(e) => e,
            None => return -3,
        };
        STOP_FD.store(engine.stop_fd(), Ordering::SeqCst);
        engine.run();
        STOP_FD.store(-1, Ordering::SeqCst);
        0
    });
    res.unwrap_or(-1)
}

/// Kotlin: external fun stop()  (נקרא מ-thread אחר)
#[no_mangle]
pub extern "system" fn Java_com_example_firewall_NativeCore_stop(_env: Env, _this: *mut c_void) {
    let fd = STOP_FD.load(Ordering::SeqCst);
    if fd >= 0 {
        let one: u64 = 1;
        unsafe {
            crate::sys::write(fd, &one as *const u64 as *const c_void, 8);
        }
    }
}

/// Kotlin: external fun setPolicy(text: String)  (ראה policy.rs לפורמט)
#[no_mangle]
pub extern "system" fn Java_com_example_firewall_NativeCore_setPolicy(
    env: Env,
    _this: *mut c_void,
    text: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| unsafe {
        type GetChars = unsafe extern "C" fn(Env, *mut c_void, *mut u8) -> *const c_char;
        type Release = unsafe extern "C" fn(Env, *mut c_void, *const c_char);
        let get: GetChars = std::mem::transmute(fnptr(env, 169));
        let rel: Release = std::mem::transmute(fnptr(env, 170));
        let p = get(env, text, std::ptr::null_mut());
        if p.is_null() {
            return;
        }
        let s = CStr::from_ptr(p).to_string_lossy().into_owned();
        rel(env, text, p);
        shared().set_policy(Policy::parse(&s));
    });
}

/// Kotlin: external fun setNetwork(kind: Int, trusted: Boolean)   kind: 0=אין 1=ווייפי 2=סים 3=אחר
#[no_mangle]
pub extern "system" fn Java_com_example_firewall_NativeCore_setNetwork(
    _env: Env,
    _this: *mut c_void,
    kind: c_int,
    trusted: u8,
) {
    shared().set_net(kind.clamp(0, 3) as u8, trusted != 0);
}
