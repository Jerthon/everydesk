// Liga direto no SONAME da libpam: o módulo não depende do pacote -devel para compilar, e o símbolo
// é o mesmo que o processo do greeter já carregou.
fn main() {
    println!("cargo:rustc-link-arg=-l:libpam.so.0");
}
