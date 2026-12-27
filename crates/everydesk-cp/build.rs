// `#[sqlx::test]` aborta sem DATABASE_URL; a cfg permite marcar os testes de integração como
// ignorados (com aviso) em vez de falharem em máquinas sem Postgres.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(everydesk_pg)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    println!("cargo::rerun-if-changed=migrations");
    if std::env::var_os("DATABASE_URL").is_some() {
        println!("cargo::rustc-cfg=everydesk_pg");
    } else {
        println!(
            "cargo::warning=DATABASE_URL ausente: testes de integração com Postgres do everydesk-cp serão ignorados"
        );
    }
}
