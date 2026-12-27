//! Opções de linha de comando. O agente de sessão monta a linha; nada aqui é segredo.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    /// Sessão do titular pelo portal e PipeWire.
    Portal,
    /// Tela sintética e eco da entrada na saída padrão: só no modo de teste.
    Pattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A tela física continua mostrando a sessão.
    Shared,
    /// Com a ordem do agente, a tela física vai para a tela de login e o remoto vê a sessão num monitor
    /// virtual (SPEC §6.18).
    Private,
}

impl Mode {
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "shared" => Ok(Self::Shared),
            "private" => Ok(Self::Private),
            other => bail!("o modo é shared ou private, não {other}"),
        }
    }

    /// Como o agente e o cliente nomeiam o modo (o `SessionMode` do `everydesk-core`).
    pub fn wire(self) -> &'static str {
        match self {
            Self::Shared => "SHARED_ASSISTANCE",
            Self::Private => "PRIVATE_EXISTING",
        }
    }

    /// O pedido do cliente EveryDesk no `clientDigProductId` (`EVERYDESK:<MODO>`, T-255), no formato do
    /// `SessionMode::connection_request` do `everydesk-core`. `None`: o cliente não pediu modo (o mstsc
    /// põe outra coisa no campo); `Some(None)`: pediu um modo que este servidor não tem.
    pub fn requested(product_id: &str) -> Option<Option<Self>> {
        let wanted = product_id.split('\0').next()?.strip_prefix("EVERYDESK:")?;
        Some(
            [Self::Shared, Self::Private]
                .into_iter()
                .find(|mode| mode.wire() == wanted),
        )
    }
}

/// Porta de um endpoint da conta e os modos das conexões que chegam por ela (T-198).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listener {
    pub addr: SocketAddr,
    /// O de quem não pede modo.
    pub mode: Mode,
    /// O outro modo também vale, para o cliente que o pede (T-255).
    pub both: bool,
}

impl Listener {
    pub fn offers(self, mode: Mode) -> bool {
        self.both || self.mode == mode
    }

    /// O modo da conexão: o que o cliente pediu, se a porta o oferece, ou o padrão dela, se ele não pediu.
    /// Pedido fora da porta é recusado em vez de trocado por outro: quem pediu o privado nunca entra no
    /// compartilhado.
    pub fn mode_for(self, requested: Option<Option<Mode>>) -> Option<Mode> {
        match requested {
            None => Some(self.mode),
            Some(wanted) => wanted.filter(|&mode| self.offers(mode)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub listen: Vec<Listener>,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Conta do titular: o NLA só aceita esse usuário, como o KRdp com `Users=<titular>`. Conta de domínio
    /// vem como o SSSD a mostra, `conta` ou `conta@domínio`.
    pub user: String,
    /// Só com `--test-mode`. Sem ele, o agentd confere o NLA com o hash, que não sai dele (SPEC §6.18).
    pub nt_hash_file: Option<PathBuf>,
    /// Só com `--test-mode`: a keytab do `TERMSRV`, para o Kerberos sem o agentd (T-191).
    pub termsrv_keytab_file: Option<PathBuf>,
    /// Fim junto com a entrada padrão e as opções só de teste (hash em arquivo, pilha PAM própria,
    /// tela sintética).
    pub test_mode: bool,
    pub display: Display,
    /// Pilhas PAM fora de `/etc/pam.d`. Só com `--test-mode`: em produção quem decide é a pilha do
    /// sistema.
    pub pam_confdir: Option<PathBuf>,
    /// Bibliotecas do H.264 na ordem de preferência (T-187, T-233). Outra que não as do sistema só com
    /// `--test-mode`: carregar uma biblioteca é executar o código dela.
    pub h264_libraries: Vec<OsString>,
}

/// `conta` ou `conta@domínio` (o SSSD com nome qualificado). O `DOMÍNIO\\conta` do winbind fica de fora: o
/// ticket do Kerberos não traz o domínio NetBIOS, e a conta não teria como ser conferida.
fn valid_user(user: &str) -> bool {
    let well_formed = match user.split_once('@') {
        Some((account, domain)) => {
            !account.is_empty() && !domain.is_empty() && !domain.contains('@')
        }
        None => !user.is_empty(),
    };
    well_formed && !user.contains(['\\', '/']) && !user.chars().any(char::is_control)
}

pub fn parse(args: impl IntoIterator<Item = String>) -> anyhow::Result<Options> {
    let mut listen = None;
    let mut cert = None;
    let mut key = None;
    let mut user = None;
    let mut nt_hash_file = None;
    let mut termsrv_keytab_file = None;
    let mut test_mode = false;
    let mut pam_confdir = None;
    let mut h264_library = None;
    let mut display = Display::Portal;
    let mut mode = Mode::Shared;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let mut value = || args.next().with_context(|| format!("{flag} exige valor"));
        match flag.as_str() {
            "--listen" => listen = Some(value()?),
            "--mode" => mode = Mode::parse(&value()?).context("--mode")?,
            "--cert" => cert = Some(PathBuf::from(value()?)),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--user" => user = Some(value()?),
            "--nt-hash-file" => nt_hash_file = Some(PathBuf::from(value()?)),
            "--termsrv-keytab-file" => termsrv_keytab_file = Some(PathBuf::from(value()?)),
            "--test-mode" => test_mode = true,
            "--pam-confdir" => pam_confdir = Some(PathBuf::from(value()?)),
            "--h264-library" => h264_library = Some(OsString::from(value()?)),
            "--display" => {
                display = match value()?.as_str() {
                    "portal" => Display::Portal,
                    "pattern" => Display::Pattern,
                    other => bail!("--display espera portal ou pattern, não {other}"),
                };
            }
            other => bail!("opção desconhecida: {other}"),
        }
    }
    let user = user.context("--user é obrigatório")?;
    if !valid_user(&user) {
        bail!("--user espera o nome da conta como o sistema o mostra: conta ou conta@domínio");
    }
    if pam_confdir.is_some() && !test_mode {
        bail!("--pam-confdir só vale com --test-mode");
    }
    if h264_library.is_some() && !test_mode {
        bail!("--h264-library só vale com --test-mode");
    }
    if display == Display::Pattern && !test_mode {
        bail!("--display pattern só vale com --test-mode");
    }
    if nt_hash_file.is_some() && !test_mode {
        bail!("--nt-hash-file só vale com --test-mode: em produção o agente confere o NLA");
    }
    if termsrv_keytab_file.is_some() && !test_mode {
        bail!(
            "--termsrv-keytab-file só vale com --test-mode: em produção o agente confere o ticket"
        );
    }
    let listen = listeners(&listen.context("--listen é obrigatório")?, mode)?;
    if nt_hash_file.is_some() && listen.iter().any(|l| l.offers(Mode::Private)) {
        bail!("o modo private exige o agente: sem ele, ninguém autoriza a conexão");
    }
    Ok(Options {
        listen,
        cert: cert.context("--cert é obrigatório")?,
        key: key.context("--key é obrigatório")?,
        user,
        nt_hash_file,
        termsrv_keytab_file,
        test_mode,
        display,
        pam_confdir,
        h264_libraries: h264_library.map_or_else(
            || everydesk_h264::SONAMES.map(OsString::from).into(),
            |library| vec![library],
        ),
    })
}

/// `IP:porta[=modo]` ou `IP:porta=padrão+outro`, separados por vírgula; sem o modo, vale o de `--mode`.
fn listeners(spec: &str, default: Mode) -> anyhow::Result<Vec<Listener>> {
    let mut listeners: Vec<Listener> = Vec::new();
    for item in spec.split(',') {
        let (addr, (mode, both)) = match item.split_once('=') {
            Some((addr, modes)) => (addr, both_modes(modes).context("--listen")?),
            None => (item, (default, false)),
        };
        let addr = addr
            .parse::<SocketAddr>()
            .with_context(|| format!("--listen espera IP:porta, não {addr:?}"))?;
        // A porta 0 dos testes é sorteada a cada uma.
        if addr.port() != 0 && listeners.iter().any(|l| l.addr == addr) {
            bail!("--listen repete {addr}");
        }
        listeners.push(Listener { addr, mode, both });
    }
    Ok(listeners)
}

fn both_modes(value: &str) -> anyhow::Result<(Mode, bool)> {
    let Some((first, second)) = value.split_once('+') else {
        return Ok((Mode::parse(value)?, false));
    };
    let first = Mode::parse(first)?;
    if Mode::parse(second)? == first {
        bail!("modo repetido em {value}");
    }
    Ok((first, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn parses_full_line() {
        let options = parse(args(
            "--listen 0.0.0.0:3389 --cert c.pem --key k.pem --user maria",
        ))
        .unwrap();
        assert_eq!(
            options.listen,
            [Listener {
                addr: "0.0.0.0:3389".parse().unwrap(),
                mode: Mode::Shared,
                both: false,
            }]
        );
        assert_eq!(options.user, "maria");
        assert!(!options.test_mode);
        assert_eq!(options.nt_hash_file, None);
        assert_eq!(options.display, Display::Portal);
    }

    #[test]
    fn each_port_has_its_mode() {
        let options = parse(args(
            "--listen [::]:3389=private,10.0.0.5:3388,[::]:3390=shared --mode private \
             --cert c --key k --user m",
        ))
        .unwrap();
        let modes: Vec<(u16, Mode)> = options
            .listen
            .iter()
            .map(|l| (l.addr.port(), l.mode))
            .collect();
        assert_eq!(
            modes,
            [
                (3389, Mode::Private),
                (3388, Mode::Private),
                (3390, Mode::Shared)
            ]
        );
        let base = "--cert c --key k --user m --listen";
        assert!(parse(args(&format!("{base} [::]:3389=vnc"))).is_err());
        assert!(parse(args(&format!("{base} [::]:3389,[::]:3389=private"))).is_err());
        assert!(parse(args(&format!("{base} 3389=shared"))).is_err());
        // Os testes sorteiam as portas.
        assert_eq!(
            parse(args(&format!("{base} 127.0.0.1:0,127.0.0.1:0=private")))
                .unwrap()
                .listen
                .len(),
            2
        );
    }

    /// Uma porta com os dois modos (T-255): o primeiro vale para quem não pede.
    #[test]
    fn a_port_may_offer_both_modes() {
        let options = parse(args(
            "--listen [::]:3389=private+shared,[::]:3390=shared --cert c --key k --user m",
        ))
        .unwrap();
        let both = options.listen[0];
        assert_eq!((both.mode, both.both), (Mode::Private, true));
        assert!(both.offers(Mode::Shared) && both.offers(Mode::Private));
        assert!(!options.listen[1].offers(Mode::Private));
        let base = "--cert c --key k --user m --listen";
        assert!(parse(args(&format!("{base} [::]:3389=private+private"))).is_err());
        assert!(parse(args(&format!("{base} [::]:3389=private+shared+private"))).is_err());
        assert!(parse(args(&format!("{base} [::]:3389=private+"))).is_err());
        assert!(
            parse(args(&format!(
                "{base} 127.0.0.1:0=shared+private --test-mode --nt-hash-file h"
            )))
            .is_err(),
            "sem o agente ninguém autoriza o privado"
        );
    }

    /// O pedido vem no formato do `SessionMode::connection_request` do `everydesk-core`.
    #[test]
    fn the_mode_of_the_connection_is_the_requested_one_or_the_default() {
        assert_eq!(
            Mode::requested("EVERYDESK:SHARED_ASSISTANCE"),
            Some(Some(Mode::Shared))
        );
        assert_eq!(
            Mode::requested("EVERYDESK:PRIVATE_EXISTING\0lixo"),
            Some(Some(Mode::Private))
        );
        assert_eq!(Mode::requested("EVERYDESK:REMOTE_LOGIN"), Some(None));
        assert_eq!(Mode::requested("00330-80000-00000-AA000"), None);
        assert_eq!(Mode::requested(""), None);
        let private = Listener {
            addr: "[::]:3389".parse().unwrap(),
            mode: Mode::Private,
            both: false,
        };
        assert_eq!(private.mode_for(None), Some(Mode::Private));
        assert_eq!(
            private.mode_for(Some(Some(Mode::Private))),
            Some(Mode::Private)
        );
        assert_eq!(private.mode_for(Some(Some(Mode::Shared))), None);
        assert_eq!(private.mode_for(Some(None)), None);
        let both = Listener {
            both: true,
            ..private
        };
        assert_eq!(both.mode_for(Some(Some(Mode::Shared))), Some(Mode::Shared));
        assert_eq!(both.mode_for(None), Some(Mode::Private));
    }

    #[test]
    fn private_mode_needs_the_agent() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m --mode private";
        assert_eq!(parse(args(line)).unwrap().listen[0].mode, Mode::Private);
        assert!(parse(args(&format!("{line} --test-mode --nt-hash-file h"))).is_err());
        let mixed = "--listen 127.0.0.1:0,127.0.0.1:0=private --cert c --key k --user m";
        assert!(parse(args(&format!("{mixed} --test-mode --nt-hash-file h"))).is_err());
        assert!(
            parse(args(
                "--listen 127.0.0.1:0 --cert c --key k --user m --mode vnc"
            ))
            .is_err()
        );
    }

    #[test]
    fn pattern_only_in_test_mode() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m --display pattern";
        assert!(parse(args(line)).is_err());
        let options = parse(args(&format!("{line} --test-mode"))).unwrap();
        assert_eq!(options.display, Display::Pattern);
        assert!(
            parse(args(
                "--listen 127.0.0.1:0 --cert c --key k --user m --display vnc"
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_missing_or_bad_values() {
        assert!(parse(args("--listen 0.0.0.0:3389 --cert c --key k")).is_err());
        assert!(parse(args("--listen 3389 --cert c --key k --user m")).is_err());
        assert!(parse(args("--listen 0.0.0.0:1 --cert c --key k --user DOM\\m")).is_err());
        assert!(parse(args("--desconhecida")).is_err());
        assert!(parse(args("--listen")).is_err());
    }

    /// Conta de domínio como o SSSD a mostra entra (T-191); a do winbind, com o domínio NetBIOS, não.
    #[test]
    fn user_is_the_account_with_or_without_the_domain() {
        let line = "--listen 0.0.0.0:1 --cert c --key k --user";
        for user in ["maria", "maria@everydesk.test"] {
            assert_eq!(parse(args(&format!("{line} {user}"))).unwrap().user, user);
        }
        for user in ["maria@", "@everydesk.test", "a@b@c", "DOM\\maria", "a/b"] {
            assert!(parse(args(&format!("{line} {user}"))).is_err(), "{user}");
        }
    }

    #[test]
    fn hash_file_only_in_test_mode() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m --nt-hash-file h";
        assert!(parse(args(line)).is_err());
        let options = parse(args(&format!("{line} --test-mode"))).unwrap();
        assert_eq!(options.nt_hash_file, Some(PathBuf::from("h")));
    }

    #[test]
    fn keytab_file_only_in_test_mode() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m --termsrv-keytab-file t";
        assert!(parse(args(line)).is_err());
        let options = parse(args(&format!("{line} --test-mode"))).unwrap();
        assert_eq!(options.termsrv_keytab_file, Some(PathBuf::from("t")));
    }

    #[test]
    fn pam_confdir_only_in_test_mode() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m --pam-confdir d";
        assert!(parse(args(line)).is_err());
        let options = parse(args(&format!("{line} --test-mode"))).unwrap();
        assert_eq!(options.pam_confdir, Some(PathBuf::from("d")));
    }

    #[test]
    fn h264_library_only_in_test_mode() {
        let line = "--listen 127.0.0.1:0 --cert c --key k --user m";
        assert_eq!(
            parse(args(line)).unwrap().h264_libraries,
            everydesk_h264::SONAMES
        );
        let custom = format!("{line} --h264-library /tmp/x.so");
        assert!(parse(args(&custom)).is_err());
        let options = parse(args(&format!("{custom} --test-mode"))).unwrap();
        assert_eq!(options.h264_libraries, ["/tmp/x.so"]);
    }
}
