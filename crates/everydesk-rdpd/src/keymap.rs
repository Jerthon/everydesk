//! Texto do teclado virtual por teclas de verdade no KWin (T-258). O KWin digita o keysym que pede Shift
//! ou AltGr pondo o modificador só no estado dele, sem apertar tecla, e o método de entrada (IBus) recebe a
//! tecla antes do modificador: o "@" do ABNT2 sai "2", e o Shift sobra para o caractere seguinte. Aqui o
//! keymap da sessão, que o `wl_keyboard` do Wayland dá, diz a tecla e os modificadores de cada caractere,
//! e o portal recebe Shift, AltGr e a tecla como teclas, nessa ordem, como de um teclado físico.
// A libxkbcommon é a do próprio KWin, aberta em tempo de execução: as chamadas a ela são `unsafe`.
#![allow(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use everydesk_rdpd::input::{Action, Held};
use wayland_client::protocol::{wl_keyboard, wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, QueueHandle, WEnum};
use xkbcommon_dl::{
    XkbCommon, xkb_context, xkb_context_flags, xkb_key_direction, xkb_keymap,
    xkb_keymap_compile_flags, xkb_keymap_format, xkb_state,
};

/// O código de tecla do xkb é o do evdev mais 8.
const EVDEV_OFFSET: u32 = 8;
const KEY_LEFTSHIFT: u32 = 42;
const KEY_RIGHTALT: u32 = 100;
const XK_SHIFT_L: u32 = 0xffe1;
const XK_SHIFT_R: u32 = 0xffe2;
const XK_ISO_LEVEL3_SHIFT: u32 = 0xfe03;
const XK_DEAD_GRAVE: u32 = 0xfe50;
const XK_DEAD_ACUTE: u32 = 0xfe51;
const XK_DEAD_CIRCUMFLEX: u32 = 0xfe52;
const XK_DEAD_TILDE: u32 = 0xfe53;
const XK_DEAD_DIAERESIS: u32 = 0xfe57;
/// Acentuados de cada tecla morta e as letras deles, na mesma ordem. É o que o layout costuma não ter como
/// tecla própria: o "ã" do ABNT2 é o til e o "a", que o método de entrada ou o app compõem.
const ACCENTS: [(u32, &str, &str); 5] = [
    (XK_DEAD_GRAVE, "àèìòùÀÈÌÒÙ", "aeiouAEIOU"),
    (XK_DEAD_ACUTE, "áéíóúýÁÉÍÓÚÝ", "aeiouyAEIOUY"),
    (XK_DEAD_CIRCUMFLEX, "âêîôûÂÊÎÔÛ", "aeiouAEIOU"),
    (XK_DEAD_TILDE, "ãõñÃÕÑ", "aonAON"),
    (XK_DEAD_DIAERESIS, "äëïöüÿÄËÏÖÜ", "aeiouyAEIOU"),
];
/// O keymap do KWin tem perto de 100 KiB.
const MAX_KEYMAP: usize = 4 << 20;
const KEYMAP_TIMEOUT: Duration = Duration::from_secs(2);
/// O layout ativo vem do KWin a cada lote com texto; sem resposta nesse prazo, fica o de antes.
const LAYOUT_TIMEOUT: Duration = Duration::from_millis(250);

/// A tecla de um caractere no layout ativo e as de nível (Shift, AltGr) que ele pede, em códigos evdev.
#[derive(Debug, Clone, PartialEq)]
pub struct Chord {
    pub key: i32,
    pub modifiers: Vec<i32>,
}

/// Como o caractere sai no layout ativo: a tecla dele, com a tecla morta antes quando é acentuado sem
/// tecla própria.
#[derive(Debug, Clone, PartialEq)]
pub struct Strokes {
    pub dead: Option<Chord>,
    pub chord: Chord,
}

/// A tecla morta e a letra (keysyms; no Latin-1, o próprio código) de um acentuado.
fn accent(keysym: u32) -> Option<(u32, u32)> {
    let accented = char::from_u32(keysym)?;
    ACCENTS.iter().find_map(|&(dead, accents, letters)| {
        let at = accents.chars().position(|c| c == accented)?;
        letters
            .chars()
            .nth(at)
            .map(|letter| (dead, u32::from(letter)))
    })
}

pub struct Keymap {
    xkb: &'static XkbCommon,
    context: *mut xkb_context,
    keymap: *mut xkb_keymap,
    /// As teclas (código do xkb) que, sozinhas, dão o Shift e o nível 3 (AltGr).
    shift: Option<u32>,
    level3: Option<u32>,
}

// SAFETY: o keymap compilado não muda e só esta estrutura tem os ponteiros; ela passa de uma thread a
// outra inteira, sem uso ao mesmo tempo (não é `Sync`).
unsafe impl Send for Keymap {}

impl Keymap {
    /// O keymap no formato de texto, como o `wl_keyboard` manda.
    pub fn from_text(text: &[u8]) -> anyhow::Result<Self> {
        let len = text
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(text.len());
        Self::compile(|xkb, context| {
            // SAFETY: o texto vale durante a chamada, e o comprimento não passa dele.
            unsafe {
                (xkb.xkb_keymap_new_from_buffer)(
                    context,
                    text.as_ptr().cast(),
                    len,
                    xkb_keymap_format::XKB_KEYMAP_FORMAT_TEXT_V1,
                    xkb_keymap_compile_flags::XKB_KEYMAP_COMPILE_NO_FLAGS,
                )
            }
        })
    }

    /// Layout pelos nomes do xkeyboard-config, como o compositor compila.
    #[cfg(test)]
    fn from_names(layout: &str, variant: &str) -> anyhow::Result<Self> {
        let name = |name: &str| std::ffi::CString::new(name).expect("nome sem NUL");
        let (rules, model, layout, variant) =
            (name("evdev"), name("pc105"), name(layout), name(variant));
        let names = xkbcommon_dl::xkb_rule_names {
            rules: rules.as_ptr(),
            model: model.as_ptr(),
            layout: layout.as_ptr(),
            variant: variant.as_ptr(),
            options: std::ptr::null(),
        };
        Self::compile(|xkb, context| {
            // SAFETY: os nomes valem durante a chamada.
            unsafe {
                (xkb.xkb_keymap_new_from_names)(
                    context,
                    &names,
                    xkb_keymap_compile_flags::XKB_KEYMAP_COMPILE_NO_FLAGS,
                )
            }
        })
    }

    fn compile(
        new: impl FnOnce(&'static XkbCommon, *mut xkb_context) -> *mut xkb_keymap,
    ) -> anyhow::Result<Self> {
        let xkb = xkbcommon_dl::xkbcommon_option()
            .ok_or_else(|| anyhow!("a libxkbcommon.so.0 não abriu"))?;
        // SAFETY: sem argumento além das flags; o nulo é tratado.
        let context = unsafe { (xkb.xkb_context_new)(xkb_context_flags::XKB_CONTEXT_NO_FLAGS) };
        if context.is_null() {
            bail!("a libxkbcommon não criou o contexto");
        }
        let keymap = new(xkb, context);
        if keymap.is_null() {
            // SAFETY: o contexto acabou de ser criado e não tem outro dono.
            unsafe { (xkb.xkb_context_unref)(context) };
            bail!("a libxkbcommon recusou o keymap");
        }
        let mut this = Self {
            xkb,
            context,
            keymap,
            shift: None,
            level3: None,
        };
        this.shift = this.modifier_key(&[XK_SHIFT_L, XK_SHIFT_R], KEY_LEFTSHIFT + EVDEV_OFFSET);
        this.level3 = this.modifier_key(&[XK_ISO_LEVEL3_SHIFT], KEY_RIGHTALT + EVDEV_OFFSET);
        Ok(this)
    }

    /// A tecla cujo primeiro nível é um dos keysyms; a de costume primeiro.
    fn modifier_key(&self, keysyms: &[u32], usual: u32) -> Option<u32> {
        let gives = |keycode| {
            self.base_keysyms(keycode)
                .iter()
                .any(|keysym| keysyms.contains(keysym))
        };
        if gives(usual) {
            return Some(usual);
        }
        self.keycodes().find(|&keycode| gives(keycode))
    }

    fn base_keysyms(&self, keycode: u32) -> &[u32] {
        let mut keysyms: *const u32 = std::ptr::null();
        // SAFETY: tecla fora do keymap dá zero; o ponteiro devolvido aponta para dentro do keymap.
        let count = unsafe {
            (self.xkb.xkb_keymap_key_get_syms_by_level)(self.keymap, keycode, 0, 0, &mut keysyms)
        };
        match usize::try_from(count) {
            Ok(count) if count > 0 && !keysyms.is_null() => {
                // SAFETY: `count` keysyms a partir de `keysyms`, que vivem enquanto o keymap (`self`).
                unsafe { std::slice::from_raw_parts(keysyms, count) }
            }
            _ => &[],
        }
    }

    fn keycodes(&self) -> std::ops::RangeInclusive<u32> {
        // SAFETY: consultas ao keymap, que vive enquanto `self`.
        let (min, max) = unsafe {
            (
                (self.xkb.xkb_keymap_min_keycode)(self.keymap),
                (self.xkb.xkb_keymap_max_keycode)(self.keymap),
            )
        };
        min.max(EVDEV_OFFSET)..=max
    }

    /// Primeiro sem modificador, depois com Shift, AltGr e os dois: entre as teclas que dão o caractere, a
    /// que pede menos. O KWin escolhe pela ordem dos códigos, e no ABNT2 a "/" iria por AltGr+Q em vez da
    /// tecla dela.
    pub fn chord(&self, keysym: u32, layout: u32) -> Option<Chord> {
        let combinations: [&[Option<u32>]; 4] = [
            &[],
            &[self.shift],
            &[self.level3],
            &[self.shift, self.level3],
        ];
        let evdev = |keycode: u32| i32::try_from(keycode - EVDEV_OFFSET).ok();
        for combination in combinations {
            let Some(modifiers) = combination.iter().copied().collect::<Option<Vec<u32>>>() else {
                continue;
            };
            let state = State::new(self, layout, &modifiers)?;
            let found = self
                .keycodes()
                .filter(|keycode| !modifiers.contains(keycode))
                .find(|&keycode| state.keysym(keycode) == keysym);
            if let Some(key) = found {
                return Some(Chord {
                    key: evdev(key)?,
                    modifiers: modifiers.into_iter().map(evdev).collect::<Option<_>>()?,
                });
            }
        }
        None
    }

    /// O caractere pela tecla dele; o acentuado sem tecla própria, pela tecla morta e a letra.
    pub fn strokes(&self, keysym: u32, layout: u32) -> Option<Strokes> {
        if let Some(chord) = self.chord(keysym, layout) {
            return Some(Strokes { dead: None, chord });
        }
        let (dead, letter) = accent(keysym)?;
        Some(Strokes {
            dead: Some(self.chord(dead, layout)?),
            chord: self.chord(letter, layout)?,
        })
    }
}

impl Drop for Keymap {
    fn drop(&mut self) {
        // SAFETY: os dois foram criados em `compile` e só esta estrutura os tem.
        unsafe {
            (self.xkb.xkb_keymap_unref)(self.keymap);
            (self.xkb.xkb_context_unref)(self.context);
        }
    }
}

/// Estado do teclado com o layout e as teclas de nível apertadas, só para perguntar o que cada tecla dá.
struct State<'a> {
    keymap: &'a Keymap,
    state: *mut xkb_state,
}

impl<'a> State<'a> {
    fn new(keymap: &'a Keymap, layout: u32, modifiers: &[u32]) -> Option<Self> {
        let xkb = keymap.xkb;
        // SAFETY: o keymap vive enquanto o estado (`'a`); o nulo é tratado.
        let state = unsafe { (xkb.xkb_state_new)(keymap.keymap) };
        if state.is_null() {
            return None;
        }
        // SAFETY: estado recém-criado, só desta função.
        unsafe {
            (xkb.xkb_state_update_mask)(state, 0, 0, 0, 0, 0, layout);
            for &key in modifiers {
                (xkb.xkb_state_update_key)(state, key, xkb_key_direction::XKB_KEY_DOWN);
            }
        }
        Some(Self { keymap, state })
    }

    fn keysym(&self, keycode: u32) -> u32 {
        // SAFETY: consulta ao estado, que vive enquanto `self`.
        unsafe { (self.keymap.xkb.xkb_state_key_get_one_sym)(self.state, keycode) }
    }
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        // SAFETY: criado em `new` e só desta estrutura.
        unsafe { (self.keymap.xkb.xkb_state_unref)(self.state) }
    }
}

/// O keymap que o compositor da sessão dá a quem pede o teclado do seat.
fn session_keymap() -> anyhow::Result<Keymap> {
    let connection =
        Connection::connect_to_env().context("compositor da sessão (WAYLAND_DISPLAY)")?;
    let mut queue = connection.new_event_queue();
    let handle = queue.handle();
    connection.display().get_registry(&handle, ());
    let mut probe = Probe::default();
    // O registro, a capacidade do seat e o keymap: uma ida e volta para cada.
    for _ in 0..3 {
        queue
            .roundtrip(&mut probe)
            .context("conversa com o compositor")?;
        if probe.keymap.is_some() {
            break;
        }
    }
    let text = probe
        .keymap
        .ok_or_else(|| anyhow!("o compositor não mandou o keymap"))??;
    Keymap::from_text(&text)
}

#[derive(Default)]
struct Probe {
    seat: Option<wl_seat::WlSeat>,
    keyboard: Option<wl_keyboard::WlKeyboard>,
    keymap: Option<anyhow::Result<Vec<u8>>>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for Probe {
    fn event(
        probe: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
            && interface == "wl_seat"
            && probe.seat.is_none()
        {
            probe.seat = Some(registry.bind(name, version.min(5), handle, ()));
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for Probe {
    fn event(
        probe: &mut Self,
        seat: &wl_seat::WlSeat,
        event: wl_seat::Event,
        _: &(),
        _: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(capabilities),
        } = event
            && capabilities.contains(wl_seat::Capability::Keyboard)
            && probe.keyboard.is_none()
        {
            probe.keyboard = Some(seat.get_keyboard(handle, ()));
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Probe {
    fn event(
        probe: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_keyboard::Event::Keymap { format, fd, size } = event {
            probe.keymap = Some(read_keymap(format, fd, size));
        }
    }
}

fn read_keymap(
    format: WEnum<wl_keyboard::KeymapFormat>,
    fd: OwnedFd,
    size: u32,
) -> anyhow::Result<Vec<u8>> {
    if format != WEnum::Value(wl_keyboard::KeymapFormat::XkbV1) {
        bail!("keymap fora do formato do xkb");
    }
    let size = usize::try_from(size)?;
    if size > MAX_KEYMAP {
        bail!("keymap de {size} bytes");
    }
    let mut text = vec![0; size];
    // Pela posição: o descritor pode ser o mesmo dos outros clientes, e a leitura mexeria no deslocamento.
    std::fs::File::from(fd)
        .read_exact_at(&mut text, 0)
        .context("leitura do keymap")?;
    Ok(text)
}

/// Leva o caractere (keysym) às teclas do layout ativo e lembra das que apertou, para soltá-las com ele.
#[derive(Default)]
pub struct Typist {
    keymap: Option<Keymap>,
    /// O barramento da sessão, para o layout ativo do KWin.
    bus: Option<zbus::Connection>,
    layout: u32,
    strokes: HashMap<(u32, u32), Option<Strokes>>,
    /// Caractere ainda apertado, a tecla dele e as de nível que o servidor apertou por ele.
    typed: Vec<(i32, i32, Vec<i32>)>,
}

impl Typist {
    /// No KWin, com o keymap da sessão. Fora dele (o Mutter aperta as teclas de nível ele mesmo) ou sem o
    /// keymap, o caractere segue como keysym.
    pub async fn for_session() -> Self {
        let desktops = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        if !crate::curtain::kde_session(&desktops) {
            return Self::default();
        }
        let keymap = match tokio::time::timeout(
            KEYMAP_TIMEOUT,
            tokio::task::spawn_blocking(session_keymap),
        )
        .await
        {
            Ok(Ok(Ok(keymap))) => keymap,
            Ok(Ok(Err(e))) => {
                tracing::warn!(error = %e, "sem o keymap da sessão; o texto do teclado virtual vai como keysym");
                return Self::default();
            }
            Ok(Err(_)) | Err(_) => {
                tracing::warn!(
                    "o compositor não deu o keymap a tempo; o texto do teclado virtual vai como keysym"
                );
                return Self::default();
            }
        };
        let bus = zbus::Connection::session()
            .await
            .inspect_err(|e| tracing::warn!(error = %e, "barramento da sessão; o texto vai pelo primeiro layout"))
            .ok();
        tracing::info!("o texto do teclado virtual vai por teclas, pelo keymap da sessão");
        Self {
            keymap: Some(keymap),
            bus,
            ..Self::default()
        }
    }

    /// O layout ativo antes de um lote com caractere a apertar: o KWin pode trocá-lo por janela.
    pub async fn refresh_layout(&mut self, actions: &VecDeque<Action>) {
        let typing = actions
            .iter()
            .any(|action| matches!(action, Action::Keysym { pressed: true, .. }));
        let Some(bus) = self
            .bus
            .as_ref()
            .filter(|_| typing && self.keymap.is_some())
        else {
            return;
        };
        let call = bus.call_method(
            Some("org.kde.keyboard"),
            "/Layouts",
            Some("org.kde.KeyboardLayouts"),
            "getLayout",
            &(),
        );
        if let Ok(Ok(reply)) = tokio::time::timeout(LAYOUT_TIMEOUT, call).await
            && let Ok(layout) = reply.body().deserialize::<u32>()
        {
            self.layout = layout;
        }
    }

    /// Põe em `out` o que vai ao portal no lugar de `action`. Tecla de nível que o cliente já segura
    /// (o Shift da barra do celular) fica com ele: nem apertada de novo, nem solta com o caractere.
    pub fn expand(&mut self, action: Action, held: &Held, out: &mut Vec<Action>) {
        let Action::Keysym { keysym, pressed } = action else {
            out.push(action);
            return;
        };
        if !pressed {
            match self.typed.iter().position(|(typed, ..)| *typed == keysym) {
                Some(at) => {
                    let (_, key, modifiers) = self.typed.swap_remove(at);
                    out.push(Action::Key {
                        code: key,
                        pressed: false,
                    });
                    out.extend(release(&modifiers));
                }
                None => out.push(action),
            }
            return;
        }
        let strokes = match (&self.keymap, u32::try_from(keysym)) {
            (Some(keymap), Ok(sym)) => self
                .strokes
                .entry((sym, self.layout))
                .or_insert_with(|| keymap.strokes(sym, self.layout))
                .clone(),
            _ => None,
        };
        let Some(Strokes { dead, chord }) = strokes else {
            out.push(action);
            return;
        };
        let unheld = |modifiers: Vec<i32>| -> Vec<i32> {
            modifiers
                .into_iter()
                .filter(|&code| !held.holds_key(code))
                .collect()
        };
        if let Some(dead) = dead {
            let modifiers = unheld(dead.modifiers);
            out.extend(press(&modifiers));
            out.extend([true, false].map(|pressed| Action::Key {
                code: dead.key,
                pressed,
            }));
            out.extend(release(&modifiers));
        }
        let modifiers = unheld(chord.modifiers);
        out.extend(press(&modifiers));
        out.push(Action::Key {
            code: chord.key,
            pressed: true,
        });
        self.typed.retain(|(typed, ..)| *typed != keysym);
        self.typed.push((keysym, chord.key, modifiers));
    }
}

fn press(codes: &[i32]) -> impl Iterator<Item = Action> + '_ {
    codes.iter().map(|&code| Action::Key {
        code,
        pressed: true,
    })
}

fn release(codes: &[i32]) -> impl Iterator<Item = Action> + '_ {
    codes.iter().rev().map(|&code| Action::Key {
        code,
        pressed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_2: i32 = 3;
    const KEY_6: i32 = 7;
    const KEY_E: i32 = 18;
    const KEY_U: i32 = 22;
    const KEY_LEFTBRACE: i32 = 26;
    const KEY_A: i32 = 30;
    const KEY_SEMICOLON: i32 = 39;
    const KEY_APOSTROPHE: i32 = 40;
    const KEY_SLASH: i32 = 53;
    const KEY_RO: i32 = 89;
    const SHIFT: i32 = 42;
    const ALTGR: i32 = 100;

    fn abnt2() -> Keymap {
        Keymap::from_names("br", "abnt2").expect("ABNT2 pela libxkbcommon e o xkeyboard-config")
    }

    fn chord(key: i32, modifiers: &[i32]) -> Option<Chord> {
        Some(Chord {
            key,
            modifiers: modifiers.to_vec(),
        })
    }

    fn key(code: i32, pressed: bool) -> Action {
        Action::Key { code, pressed }
    }

    fn keysym(c: char, pressed: bool) -> Action {
        Action::Keysym {
            keysym: c as i32,
            pressed,
        }
    }

    #[test]
    fn abnt2_characters_go_by_their_keys_and_levels() {
        let keymap = abnt2();
        // No Latin-1, o keysym é o próprio código do caractere.
        let of = |c: char| keymap.chord(c as u32, 0);
        assert_eq!(of('a'), chord(KEY_A, &[]));
        assert_eq!(of('A'), chord(KEY_A, &[SHIFT]));
        assert_eq!(of('@'), chord(KEY_2, &[SHIFT]));
        assert_eq!(of('ç'), chord(KEY_SEMICOLON, &[]));
        assert_eq!(of('²'), chord(KEY_2, &[ALTGR]));
        assert_eq!(of('½'), chord(KEY_2, &[SHIFT, ALTGR]));
        // A "/" e a "?" têm tecla própria no ABNT2, e o AltGr+Q e o AltGr+W ficam de fora.
        assert_eq!(of('/'), chord(KEY_RO, &[]));
        assert_eq!(of('?'), chord(KEY_RO, &[SHIFT]));
        // Acentuado só sai com tecla morta (`strokes`), e emoji não tem tecla.
        assert_eq!(of('é'), None);
        assert_eq!(keymap.chord(0x0101_F600, 0), None);
    }

    /// Com o compositor da sessão; no contêiner do `rdpd.sh`, o socket dela montado.
    #[test]
    #[ignore = "precisa de uma sessão Wayland (WAYLAND_DISPLAY)"]
    fn keymap_comes_from_the_session_compositor() {
        let keymap = session_keymap().expect("keymap da sessão");
        assert!(
            keymap.shift.is_some(),
            "sem a tecla de Shift no keymap da sessão"
        );
        for c in ['a', 'A', '@', '/', '?', 'ç', 'ã', 'é'] {
            let strokes = keymap.strokes(c as u32, 0);
            eprintln!("{c:?}: {strokes:?}");
            if c.is_ascii() {
                assert!(strokes.is_some(), "{c:?} sem tecla no keymap da sessão");
            }
        }
    }

    #[test]
    fn active_layout_decides_the_key() {
        let us = Keymap::from_names("us", "").expect("us");
        assert_eq!(us.chord('@' as u32, 0), chord(KEY_2, &[SHIFT]));
        assert_eq!(us.chord('/' as u32, 0), chord(KEY_SLASH, &[]));
        let us_ru = Keymap::from_names("us,ru", ",").expect("us,ru");
        // "ф" (Cyrillic_ef) na tecla do A do segundo layout; o "a" não existe nele.
        assert_eq!(us_ru.chord(0x6c6, 1), chord(KEY_A, &[]));
        assert_eq!(us_ru.chord(0x6c6, 0), None);
        assert_eq!(us_ru.chord('a' as u32, 1), None);
    }

    #[test]
    fn accented_without_its_own_key_goes_by_the_dead_key() {
        let keymap = abnt2();
        let of = |c: char| keymap.strokes(c as u32, 0);
        let strokes = |dead: Option<Chord>, chord: Option<Chord>| {
            Some(Strokes {
                dead,
                chord: chord.expect("tecla da letra"),
            })
        };
        // No ABNT2, o til e, com Shift, o circunflexo vêm depois do Ç; o agudo e, com Shift, o grave, depois
        // do P; o trema é o Shift+6.
        assert_eq!(
            of('ã'),
            strokes(chord(KEY_APOSTROPHE, &[]), chord(KEY_A, &[]))
        );
        assert_eq!(
            of('Ê'),
            strokes(chord(KEY_APOSTROPHE, &[SHIFT]), chord(KEY_E, &[SHIFT]))
        );
        assert_eq!(
            of('é'),
            strokes(chord(KEY_LEFTBRACE, &[]), chord(KEY_E, &[]))
        );
        assert_eq!(
            of('à'),
            strokes(chord(KEY_LEFTBRACE, &[SHIFT]), chord(KEY_A, &[]))
        );
        assert_eq!(of('ü'), strokes(chord(KEY_6, &[SHIFT]), chord(KEY_U, &[])));
        // O que tem tecla própria vai por ela.
        assert_eq!(of('ç'), strokes(None, chord(KEY_SEMICOLON, &[])));
        // Sem tecla morta no layout, segue como keysym.
        let us = Keymap::from_names("us", "").expect("us");
        assert_eq!(us.strokes('é' as u32, 0), None);
    }

    #[test]
    fn character_presses_its_level_keys_and_releases_them_after_its_key() {
        let mut typist = Typist {
            keymap: Some(abnt2()),
            ..Typist::default()
        };
        let held = Held::default();
        let mut out = Vec::new();
        typist.expand(keysym('@', true), &held, &mut out);
        assert_eq!(out, [key(SHIFT, true), key(KEY_2, true)]);
        out.clear();
        typist.expand(keysym('@', false), &held, &mut out);
        assert_eq!(out, [key(KEY_2, false), key(SHIFT, false)]);
        out.clear();
        typist.expand(keysym('a', true), &held, &mut out);
        typist.expand(keysym('a', false), &held, &mut out);
        assert_eq!(out, [key(KEY_A, true), key(KEY_A, false)]);
        // A tecla morta vai e volta antes da letra, cada uma com o seu Shift.
        out.clear();
        typist.expand(keysym('Ê', true), &held, &mut out);
        assert_eq!(
            out,
            [
                key(SHIFT, true),
                key(KEY_APOSTROPHE, true),
                key(KEY_APOSTROPHE, false),
                key(SHIFT, false),
                key(SHIFT, true),
                key(KEY_E, true),
            ]
        );
        out.clear();
        typist.expand(keysym('Ê', false), &held, &mut out);
        assert_eq!(out, [key(KEY_E, false), key(SHIFT, false)]);
    }

    #[test]
    fn shift_the_client_holds_stays_with_the_client() {
        let mut typist = Typist {
            keymap: Some(abnt2()),
            ..Typist::default()
        };
        let mut held = Held::default();
        held.track(key(SHIFT, true));
        let mut out = Vec::new();
        typist.expand(keysym('A', true), &held, &mut out);
        typist.expand(keysym('A', false), &held, &mut out);
        assert_eq!(out, [key(KEY_A, true), key(KEY_A, false)]);
    }

    #[test]
    fn without_a_key_the_keysym_goes_as_before() {
        let mut out = Vec::new();
        let held = Held::default();
        let mut typist = Typist {
            keymap: Some(abnt2()),
            ..Typist::default()
        };
        let emoji = |pressed| Action::Keysym {
            keysym: 0x0101_F600,
            pressed,
        };
        typist.expand(emoji(true), &held, &mut out);
        typist.expand(emoji(false), &held, &mut out);
        assert_eq!(out, [emoji(true), emoji(false)]);
        // Fora do KWin não há keymap: nada muda.
        out.clear();
        let mut elsewhere = Typist::default();
        elsewhere.expand(keysym('@', true), &held, &mut out);
        elsewhere.expand(Action::MoveBy { dx: 1.0, dy: 0.0 }, &held, &mut out);
        assert_eq!(
            out,
            [keysym('@', true), Action::MoveBy { dx: 1.0, dy: 0.0 }]
        );
    }
}
