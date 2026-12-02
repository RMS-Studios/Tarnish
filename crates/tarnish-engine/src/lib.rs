//! Safe Rust wrapper around Ghidra's decompiler engine.
//!
//! The engine needs a processor spec directory (with compiled `.sla` files),
//! the program's memory as sections, and optionally function names. Then it
//! decompiles one function at a time.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;

extern "C" {
    fn tarnish_create() -> *mut c_void;
    fn tarnish_destroy(ctx: *mut c_void);
    fn tarnish_add_section(ctx: *mut c_void, addr: u64, data: *const u8, len: usize, readonly: c_int);
    fn tarnish_add_symbol(ctx: *mut c_void, addr: u64, name: *const c_char);
    fn tarnish_set_function_end(ctx: *mut c_void, start: u64, end: u64);
    fn tarnish_write_bytes(ctx: *mut c_void, addr: u64, data: *const u8, len: usize) -> usize;
    fn tarnish_add_data_symbol(ctx: *mut c_void, addr: u64, name: *const c_char, size: u32);
    fn tarnish_init(ctx: *mut c_void, spec_dir: *const c_char, target: *const c_char, err: *mut *mut c_char) -> c_int;
    fn tarnish_define_types(ctx: *mut c_void, xml: *const c_char, err: *mut *mut c_char) -> c_int;
    fn tarnish_set_signature(ctx: *mut c_void, addr: u64, xml: *const c_char, err: *mut *mut c_char) -> c_int;
    fn tarnish_set_call_signature(ctx: *mut c_void, func: u64, call: u64, xml: *const c_char, err: *mut *mut c_char) -> c_int;
    fn tarnish_decompile(ctx: *mut c_void, addr: u64, out: *mut *mut c_char) -> c_int;
    fn tarnish_free_string(s: *mut c_char);
    fn tarnish_compile_spec_main(argc: c_int, argv: *mut *mut c_char) -> c_int;
}

/// One decompiler session over one program image. Not thread-safe (the engine
/// keeps global state), so it is neither Send nor Sync.
pub struct Decompiler {
    ctx: *mut c_void,
    ready: bool,
}

impl Decompiler {
    pub fn new() -> Self {
        Self { ctx: unsafe { tarnish_create() }, ready: false }
    }

    /// Map bytes at a virtual address. Normally before [`Decompiler::init`];
    /// a section added later (a patch's code cave) is mapped too.
    pub fn add_section(&mut self, addr: u64, data: &[u8], readonly: bool) {
        unsafe { tarnish_add_section(self.ctx, addr, data.as_ptr(), data.len(), readonly as c_int) }
    }

    /// Where a function ends (exclusive). Jump-table targets outside it are
    /// treated as a misread table.
    pub fn set_function_end(&mut self, start: u64, end: u64) {
        unsafe { tarnish_set_function_end(self.ctx, start, end) }
    }

    /// Overwrites mapped bytes (a binary patch); later decompiles see them.
    /// Returns how many of the bytes fell inside a section.
    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> usize {
        unsafe { tarnish_write_bytes(self.ctx, addr, data.as_ptr(), data.len()) }
    }

    /// Name a function so calls to it show up by name.
    pub fn add_symbol(&mut self, addr: u64, name: &str) {
        let name = CString::new(name.replace('\0', "")).unwrap();
        unsafe { tarnish_add_symbol(self.ctx, addr, name.as_ptr()) }
    }

    /// Name a global variable of `size` bytes. Call before `init`.
    pub fn add_data_symbol(&mut self, addr: u64, name: &str, size: u32) {
        let name = CString::new(name.replace('\0', "")).unwrap();
        unsafe { tarnish_add_data_symbol(self.ctx, addr, name.as_ptr(), size.max(1)) }
    }

    /// `target` is a Ghidra language id with compiler, e.g. `x86:LE:64:default:windows`.
    pub fn init(&mut self, spec_dir: &Path, target: &str) -> Result<(), String> {
        let dir = CString::new(spec_dir.to_string_lossy().as_bytes()).unwrap();
        let target = CString::new(target).unwrap();
        let mut err = std::ptr::null_mut();
        let rc = unsafe { tarnish_init(self.ctx, dir.as_ptr(), target.as_ptr(), &mut err) };
        if rc == 0 {
            self.ready = true;
            Ok(())
        } else {
            Err(take_string(err).trim().to_string())
        }
    }

    /// Defines types from Ghidra's XML type format, wrapped in `<types>...</types>`.
    pub fn define_types(&mut self, xml: &str) -> Result<(), String> {
        let xml = CString::new(xml).map_err(|e| e.to_string())?;
        let mut err = std::ptr::null_mut();
        let rc = unsafe { tarnish_define_types(self.ctx, xml.as_ptr(), &mut err) };
        if rc == 0 { Ok(()) } else { Err(take_string(err)) }
    }

    /// Locks a function's signature with exact storage. See `tarnish_set_signature`
    /// in cpp/shim.cc for the `<sig>` XML format.
    pub fn set_signature(&mut self, addr: u64, xml: &str) -> Result<(), String> {
        let x = CString::new(xml).map_err(|e| e.to_string())?;
        let mut err = std::ptr::null_mut();
        let rc = unsafe { tarnish_set_signature(self.ctx, addr, x.as_ptr(), &mut err) };
        if rc == 0 { Ok(()) } else { Err(take_string(err)) }
    }

    /// Gives the call instruction at `call` inside function `func` its own
    /// prototype (same `<sig>` XML); for indirect calls. Applies from the next
    /// decompile of `func`.
    pub fn set_call_signature(&mut self, func: u64, call: u64, xml: &str) -> Result<(), String> {
        let x = CString::new(xml).map_err(|e| e.to_string())?;
        let mut err = std::ptr::null_mut();
        let rc = unsafe { tarnish_set_call_signature(self.ctx, func, call, x.as_ptr(), &mut err) };
        if rc == 0 { Ok(()) } else { Err(take_string(err)) }
    }

    pub fn decompile(&mut self, addr: u64) -> Result<String, String> {
        let mut out = std::ptr::null_mut();
        let rc = unsafe { tarnish_decompile(self.ctx, addr, &mut out) };
        let text = take_string(out);
        if rc == 0 { Ok(text) } else { Err(text) }
    }
}

impl Default for Decompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Decompiler {
    fn drop(&mut self) {
        unsafe { tarnish_destroy(self.ctx) }
    }
}

fn take_string(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { tarnish_free_string(p) };
    s
}

/// Runs the engine's processor-spec compiler in-process with the given arguments
/// (without argv[0]). It may call `exit()` on bad input, so callers should run
/// it in a child process.
pub fn compile_spec(args: &[String]) -> i32 {
    let mut owned: Vec<CString> = std::iter::once("compile-spec".to_string())
        .chain(args.iter().cloned())
        .map(|a| CString::new(a).unwrap())
        .collect();
    let mut argv: Vec<*mut c_char> = owned.iter_mut().map(|c| c.as_ptr() as *mut c_char).collect();
    argv.push(std::ptr::null_mut());
    unsafe { tarnish_compile_spec_main((argv.len() - 1) as c_int, argv.as_mut_ptr()) }
}
