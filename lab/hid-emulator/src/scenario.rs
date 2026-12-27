use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

// Limites generosos para cenários reais e baixos o bastante para pegar erro de
// digitação (ex.: 30000 em vez de 300) antes de mexer no ponteiro do host.
const MAX_KEYS: usize = 6;
const MAX_TEXT: usize = 512;
const MAX_MOVE: i32 = 4096;
const MAX_SCROLL: i32 = 1000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Instante do envio relativo ao início do cenário: tempos absolutos não acumulam atraso.
    pub at_ms: u64,
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Ping,
    Key {
        keys: Vec<String>,
        #[serde(default)]
        action: KeyAction,
    },
    Type {
        text: String,
    },
    Move {
        dx: i32,
        dy: i32,
    },
    Click {
        #[serde(default)]
        button: MouseButton,
    },
    Scroll {
        amount: i32,
    },
    ReleaseAll,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAction {
    #[default]
    Tap,
    Press,
    Release,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    #[default]
    Left,
    Right,
    Middle,
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Command::Ping => "ping",
            Command::Key { .. } => "key",
            Command::Type { .. } => "type",
            Command::Move { .. } => "move",
            Command::Click { .. } => "click",
            Command::Scroll { .. } => "scroll",
            Command::ReleaseAll => "release_all",
        }
    }
}

pub fn parse(json: &str) -> Result<Scenario> {
    let scenario: Scenario = serde_json::from_str(json).context("cenário JSON inválido")?;
    validate(&scenario)?;
    Ok(scenario)
}

fn validate(scenario: &Scenario) -> Result<()> {
    ensure!(!scenario.steps.is_empty(), "cenário sem passos");
    let mut previous = 0;
    for (i, step) in scenario.steps.iter().enumerate() {
        ensure!(
            step.at_ms >= previous,
            "passo {i}: at_ms {} menor que o anterior",
            step.at_ms
        );
        previous = step.at_ms;
        validate_command(&step.command).with_context(|| format!("passo {i}"))?;
    }
    Ok(())
}

fn validate_command(command: &Command) -> Result<()> {
    match command {
        Command::Key { keys, .. } => {
            ensure!(
                (1..=MAX_KEYS).contains(&keys.len()),
                "key exige de 1 a {MAX_KEYS} teclas (limite do teclado HID de boot)"
            );
            for key in keys {
                // O firmware resolve o nome como atributo de adafruit_hid Keycode (A,
                // ENTER, LEFT_CONTROL); validar aqui evita descobrir o erro no meio do ciclo.
                let valid = key.starts_with(|c: char| c.is_ascii_uppercase())
                    && key
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                ensure!(valid, "nome de tecla inválido: {key:?}");
            }
        }
        Command::Type { text } => {
            ensure!(
                !text.is_empty() && text.chars().count() <= MAX_TEXT,
                "type exige de 1 a {MAX_TEXT} caracteres"
            );
            // KeyboardLayoutUS só sabe digitar ASCII imprimível, \n e \t.
            if let Some(c) = text
                .chars()
                .find(|&c| !(c == '\n' || c == '\t' || (' '..='~').contains(&c)))
            {
                bail!("caractere não digitável pelo layout US: {c:?}");
            }
        }
        Command::Move { dx, dy } => {
            ensure!(
                dx.abs() <= MAX_MOVE && dy.abs() <= MAX_MOVE,
                "move acima de {MAX_MOVE} px"
            );
        }
        Command::Scroll { amount } => {
            ensure!(amount.abs() <= MAX_SCROLL, "scroll acima de {MAX_SCROLL}")
        }
        Command::Ping | Command::Click { .. } | Command::ReleaseAll => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_step(command: &str) -> String {
        format!(r#"{{"name": "t", "steps": [{{"at_ms": 0, "command": {command}}}]}}"#)
    }

    #[test]
    fn cenario_de_exemplo_e_valido() {
        let scenario = parse(include_str!("../scenarios/teclado-mouse-basico.json")).unwrap();
        assert!(scenario.steps.len() >= 6);
        assert!(
            scenario
                .steps
                .iter()
                .any(|s| matches!(s.command, Command::Type { .. }))
        );
    }

    #[test]
    fn valores_padrao_de_acao_e_botao() {
        let scenario = parse(&with_step(r#"{"cmd": "key", "keys": ["ENTER"]}"#)).unwrap();
        assert_eq!(
            scenario.steps[0].command,
            Command::Key {
                keys: vec!["ENTER".into()],
                action: KeyAction::Tap
            }
        );
        let scenario = parse(&with_step(r#"{"cmd": "click"}"#)).unwrap();
        assert_eq!(
            scenario.steps[0].command,
            Command::Click {
                button: MouseButton::Left
            }
        );
    }

    #[test]
    fn rejeita_cenarios_invalidos() {
        let invalid = [
            with_step(r#"{"cmd": "key", "keys": []}"#),
            with_step(r#"{"cmd": "key", "keys": ["a"]}"#),
            with_step(r#"{"cmd": "key", "keys": ["__class__"]}"#),
            with_step(r#"{"cmd": "key", "keys": ["A","B","C","D","E","F","G"]}"#),
            with_step(r#"{"cmd": "type", "text": "ação"}"#),
            with_step(r#"{"cmd": "type", "text": ""}"#),
            with_step(r#"{"cmd": "move", "dx": 30000, "dy": 0}"#),
            with_step(r#"{"cmd": "move", "x": 10, "y": 0}"#),
            with_step(r#"{"cmd": "teleport"}"#),
            with_step(r#"{"cmd": "click", "button": "quarto"}"#),
            r#"{"name": "t", "steps": []}"#.to_string(),
            r#"{"name": "t", "steps": [{"at_ms": 10, "command": {"cmd": "ping"}}, {"at_ms": 5, "command": {"cmd": "ping"}}]}"#
                .to_string(),
            r#"{"name": "t", "passos": []}"#.to_string(),
        ];
        for json in invalid {
            assert!(parse(&json).is_err(), "deveria rejeitar: {json}");
        }
    }

    #[test]
    fn comando_serializa_no_formato_do_firmware() {
        let value = serde_json::to_value(Command::Key {
            keys: vec!["LEFT_CONTROL".into(), "A".into()],
            action: KeyAction::Press,
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({"cmd": "key", "keys": ["LEFT_CONTROL", "A"], "action": "press"})
        );
        assert_eq!(
            serde_json::to_value(Command::ReleaseAll).unwrap(),
            serde_json::json!({"cmd": "release_all"})
        );
    }
}
