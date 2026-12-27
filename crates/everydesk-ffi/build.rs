//! SONAME fixo: o runner Flutter liga a biblioteca pelo caminho de build e, sem SONAME, o binário
//! guardaria esse caminho absoluto em vez de achá-la em `lib/` do bundle.
fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" || target_os == "android" {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libeverydesk_ffi.so");
    }
}
