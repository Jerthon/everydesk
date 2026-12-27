//! PermissionStore do portal na sessão do usuário (`busctl --user`), onde ficam as pré-autorizações de
//! acesso remoto (`kde-authorized`/`remote-desktop`). Roda no agente de sessão, como o próprio usuário.

use crate::exec::{CommandOutput, CommandRunner};

const STORE: [&str; 3] = [
    "org.freedesktop.impl.portal.PermissionStore",
    "/org/freedesktop/impl/portal/PermissionStore",
    "org.freedesktop.impl.portal.PermissionStore",
];

async fn call(
    runner: &dyn CommandRunner,
    method: &str,
    signature: &str,
    args: &[&str],
) -> Result<CommandOutput, String> {
    let mut argv = vec!["--user", "--json=short", "call"];
    argv.extend(STORE);
    argv.extend([method, signature]);
    argv.extend(args);
    runner
        .run("busctl", &argv, None)
        .await
        .map_err(|e| e.to_string())
}

fn refused(out: &CommandOutput) -> String {
    out.stderr.trim().chars().take(200).collect()
}

/// Permissões do app; entrada inexistente é falha do `GetPermission` e conta como nenhuma.
pub async fn get(
    runner: &dyn CommandRunner,
    table: &str,
    id: &str,
    app: &str,
) -> Result<Vec<String>, String> {
    let out = call(runner, "GetPermission", "sss", &[table, id, app]).await?;
    if !out.success() {
        return Ok(Vec::new());
    }
    let reply: serde_json::Value =
        serde_json::from_str(out.stdout.trim()).map_err(|e| format!("resposta inesperada: {e}"))?;
    Ok(reply["data"][0]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect())
}

/// Cria a tabela e a entrada se faltarem; troca só as permissões deste app.
pub async fn set(
    runner: &dyn CommandRunner,
    table: &str,
    id: &str,
    app: &str,
    permissions: &[&str],
) -> Result<(), String> {
    let count = permissions.len().to_string();
    let mut args = vec![table, "true", id, app, count.as_str()];
    args.extend(permissions);
    let out = call(runner, "SetPermission", "sbssas", &args).await?;
    if out.success() {
        Ok(())
    } else {
        Err(refused(&out))
    }
}

/// Tira só este app da entrada; os outros apps dela continuam.
pub async fn delete(
    runner: &dyn CommandRunner,
    table: &str,
    id: &str,
    app: &str,
) -> Result<(), String> {
    let out = call(runner, "DeletePermission", "sss", &[table, id, app]).await?;
    if out.success() {
        Ok(())
    } else {
        Err(refused(&out))
    }
}

/// Apaga a entrada inteira, com os dados dela (a liberação guardada do portal fora do KDE).
pub async fn remove_entry(runner: &dyn CommandRunner, table: &str, id: &str) -> Result<(), String> {
    let out = call(runner, "Delete", "ss", &[table, id]).await?;
    if out.success() {
        Ok(())
    } else {
        Err(refused(&out))
    }
}
