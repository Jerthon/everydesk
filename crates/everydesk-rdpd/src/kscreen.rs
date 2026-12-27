//! Posição dos monitores virtuais do modo privado no KWin (T-190). Cada sessão do portal cria o monitor
//! dela à direita das saídas que já existem, na ordem em que as sessões começam; aqui eles ganham a
//! posição relativa do layout do cliente, ainda à direita das outras saídas, pelo `kscreen-doctor` da
//! libkscreen do Plasma. Sem ele, ficam onde o KWin os pôs: a entrada não depende disso, porque cada
//! monitor recebe o ponteiro pelo stream dele. O KWin guarda a posição junto com o conjunto de saídas, e
//! a próxima conexão com o mesmo layout já começa nela.

use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde::Deserialize;
use tokio::process::Command;

const PROGRAM: &str = "kscreen-doctor";
/// Consulta e mudança levam bem menos que isso; o KWin travado não segura o arranjo dos monitores.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct Config {
    outputs: Vec<Output>,
}

#[derive(Debug, Deserialize)]
struct Output {
    id: u32,
    name: String,
    #[serde(default)]
    connected: bool,
    /// O monitor virtual não traz o campo (não se desliga).
    enabled: Option<bool>,
    pos: Point,
    size: Size,
    #[serde(default = "unscaled")]
    scale: f64,
    /// `KScreen::Output::Rotation`: 2 e 8 são os 90° que trocam largura e altura.
    #[serde(default)]
    rotation: u32,
}

#[derive(Debug, Deserialize)]
struct Point {
    x: i32,
    y: i32,
}

#[derive(Debug, Deserialize)]
struct Size {
    width: u32,
    height: u32,
}

fn unscaled() -> f64 {
    1.0
}

impl Output {
    /// Borda direita no espaço lógico do compositor, o das posições.
    fn right(&self) -> i32 {
        let width = match self.rotation {
            2 | 8 => self.size.height,
            _ => self.size.width,
        };
        let scale = if self.scale > 0.0 { self.scale } else { 1.0 };
        self.pos.x + (f64::from(width) / scale).round() as i32
    }
}

/// Move cada saída de `wanted` (nome e posição relativa ao canto do conjunto) para a posição dela, à
/// direita das outras saídas. Devolve quantas saíram do lugar.
pub async fn arrange(wanted: &[(String, (i32, i32))]) -> anyhow::Result<usize> {
    let config = run(&["-j".to_owned()]).await?;
    let moves = plan(&config, wanted)?;
    if moves.is_empty() {
        return Ok(0);
    }
    // Só números vão no argumento: o nome da saída, que vem do compositor, fica de fora.
    let args: Vec<String> = moves
        .iter()
        .map(|(id, x, y)| format!("output.{id}.position.{x},{y}"))
        .collect();
    run(&args).await?;
    Ok(moves.len())
}

/// Id e posição nova de cada saída de `wanted` que está fora do lugar.
fn plan(config: &[u8], wanted: &[(String, (i32, i32))]) -> anyhow::Result<Vec<(u32, i32, i32)>> {
    let config: Config = serde_json::from_slice(config).context("saída do kscreen-doctor")?;
    let ours = |output: &Output| wanted.iter().any(|(name, _)| *name == output.name);
    let others: Vec<&Output> = config
        .outputs
        .iter()
        .filter(|o| o.connected && o.enabled != Some(false) && !ours(o))
        .collect();
    let left = others.iter().map(|o| o.right()).max().unwrap_or(0);
    let top = others.iter().map(|o| o.pos.y).min().unwrap_or(0);
    let mut moves = Vec::with_capacity(wanted.len());
    for (name, (dx, dy)) in wanted {
        let Some(output) = config.outputs.iter().find(|o| o.name == *name) else {
            bail!("o monitor virtual ainda não aparece no KWin");
        };
        let (x, y) = (left.saturating_add(*dx), top.saturating_add(*dy));
        if (output.pos.x, output.pos.y) != (x, y) {
            moves.push((output.id, x, y));
        }
    }
    Ok(moves)
}

async fn run(args: &[String]) -> anyhow::Result<Vec<u8>> {
    let child = Command::new(PROGRAM)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("executar o {PROGRAM}"))?;
    let output = tokio::time::timeout(TIMEOUT, child.wait_with_output())
        .await
        .with_context(|| format!("o {PROGRAM} não respondeu"))??;
    if !output.status.success() {
        bail!("o {PROGRAM} saiu com {}", output.status);
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nome, `enabled`, posição, tamanho, escala e rotação.
    type Fixture<'a> = (&'a str, Option<bool>, (i32, i32), (u32, u32), f64, u32);

    /// Como o `kscreen-doctor -j` do KWin aninhado do teste de ponta a ponta, com o campo `enabled`
    /// ausente nos monitores virtuais.
    fn config(outputs: &[Fixture<'_>]) -> Vec<u8> {
        let outputs: Vec<String> = outputs
            .iter()
            .enumerate()
            .map(|(id, (name, enabled, (x, y), (w, h), scale, rotation))| {
                let enabled = enabled.map_or(String::new(), |e| format!(r#""enabled": {e},"#));
                format!(
                    r#"{{"id": {}, "name": "{name}", "connected": true, {enabled} "pos": {{"x": {x}, "y": {y}}},
                    "size": {{"width": {w}, "height": {h}}}, "scale": {scale}, "rotation": {rotation},
                    "modes": [], "priority": 0}}"#,
                    id + 1
                )
            })
            .collect();
        format!(
            r#"{{"outputs": [{}], "screen": {{"id": 0}}}}"#,
            outputs.join(",")
        )
        .into_bytes()
    }

    const FIRST: &str = "Virtual-virtual-xdp-kde-org.everydesk.Rdpd";
    const SECOND: &str = "Virtual-virtual-xdp-kde-org.everydesk.Rdpd-1";

    fn wanted(positions: &[(&str, (i32, i32))]) -> Vec<(String, (i32, i32))> {
        positions
            .iter()
            .map(|(name, at)| ((*name).to_owned(), *at))
            .collect()
    }

    #[test]
    fn monitors_side_by_side_already_in_place_stay() {
        // Onde o portal os deixa: um depois do outro, à direita do monitor físico.
        let config = config(&[
            (SECOND, None, (3200, 0), (1920, 1080), 1.0, 1),
            (FIRST, None, (1280, 0), (1920, 1080), 1.0, 1),
            ("Virtual-0", Some(true), (0, 0), (1280, 800), 1.0, 1),
        ]);
        let wanted = wanted(&[(FIRST, (0, 0)), (SECOND, (1920, 0))]);
        assert_eq!(plan(&config, &wanted).unwrap(), []);
    }

    #[test]
    fn second_monitor_below_the_first_moves_under_it() {
        let config = config(&[
            (SECOND, None, (2560, 0), (1024, 768), 1.0, 1),
            (FIRST, None, (1280, 0), (1280, 720), 1.0, 1),
            ("Virtual-0", Some(true), (0, 0), (1280, 800), 1.0, 1),
        ]);
        let wanted = wanted(&[(FIRST, (0, 0)), (SECOND, (128, 720))]);
        assert_eq!(plan(&config, &wanted).unwrap(), [(1, 1408, 720)]);
    }

    #[test]
    fn group_goes_right_of_scaled_rotated_and_ignores_disabled_outputs() {
        // 2560 px a 125% dão 2048 lógicos; o girado conta a altura; o desligado não conta.
        let config = config(&[
            ("DP-1", Some(true), (0, -100), (2560, 1440), 1.25, 1),
            ("DP-2", Some(true), (2048, 0), (1920, 1080), 1.0, 8),
            ("HDMI-1", Some(false), (9000, 0), (1920, 1080), 1.0, 1),
            (FIRST, None, (0, 0), (1920, 1080), 1.0, 1),
            (SECOND, None, (0, 0), (1920, 1080), 1.0, 1),
        ]);
        let wanted = wanted(&[(SECOND, (0, 0)), (FIRST, (1920, 0))]);
        assert_eq!(
            plan(&config, &wanted).unwrap(),
            [(5, 3128, -100), (4, 5048, -100)]
        );
    }

    #[test]
    fn monitor_missing_from_kwin_is_an_error() {
        let config = config(&[(FIRST, None, (1280, 0), (1920, 1080), 1.0, 1)]);
        let wanted = wanted(&[(FIRST, (0, 0)), (SECOND, (1920, 0))]);
        assert!(plan(&config, &wanted).is_err());
        assert!(plan(b"nao e json", &wanted).is_err());
    }
}
