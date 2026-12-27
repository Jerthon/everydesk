//! Conferência de senha pela pilha PAM do sistema, como num login: `pam_authenticate` e
//! `pam_acct_mgmt`. Serve ao servidor próprio, na senha delegada pelo CredSSP, e ao
//! `everydeskctl`, na confirmação de senha (SPEC §6.18). A `libpam.so.0` entra pelo SONAME, como
//! no `pam_everydesk`, então compila sem o pacote -devel. Aqui também ficam o hash NT e a conferência
//! NTLMv2, para que o módulo PAM, o `everydeskctl`, o agentd e o modo de teste do servidor calculem
//! exatamente o mesmo valor.

#![allow(unsafe_code)] // ABI da libpam (conversa em C, respostas do malloc); a API pública é segura.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, PoisonError};

use hmac::{KeyInit as _, Mac as _};
use md4::Digest as _;
use zeroize::{Zeroize as _, Zeroizing};

type HmacMd5 = hmac::Hmac<md5::Md5>;

const PAM_SUCCESS: c_int = 0;
const PAM_BUF_ERR: c_int = 5;
const PAM_PERM_DENIED: c_int = 6;
const PAM_AUTH_ERR: c_int = 7;
const PAM_CRED_INSUFFICIENT: c_int = 8;
const PAM_USER_UNKNOWN: c_int = 10;
const PAM_MAXTRIES: c_int = 11;
const PAM_NEW_AUTHTOK_REQD: c_int = 12;
const PAM_ACCT_EXPIRED: c_int = 13;
const PAM_CRED_EXPIRED: c_int = 16;
const PAM_CONV_ERR: c_int = 19;
const PAM_AUTHTOK_EXPIRED: c_int = 27;

const PAM_RHOST: c_int = 4;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_MAX_NUM_MSG: usize = 32;

const PAM_SILENT: c_int = 0x8000;
const PAM_DISALLOW_NULL_AUTHTOK: c_int = 0x0001;
/// Ninguém lê mensagens dos módulos aqui, e acesso remoto não entra sem senha nem com `nullok`.
const FLAGS: c_int = PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK;

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

#[repr(C)]
struct PamConv {
    conv: ConvFn,
    appdata_ptr: *mut c_void,
}

#[repr(C)]
struct PamHandle {
    _opaque: [u8; 0],
}

#[link(name = "libpam.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut PamHandle,
    ) -> c_int;
    fn pam_start_confdir(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        confdir: *const c_char,
        pamh: *mut *mut PamHandle,
    ) -> c_int;
    fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_authenticate(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_strerror(pamh: *mut PamHandle, errnum: c_int) -> *const c_char;
    fn pam_end(pamh: *mut PamHandle, pam_status: c_int) -> c_int;
}

/// Módulos PAM não precisam ser seguros entre threads: uma conferência por vez no processo.
static SERIAL: Mutex<()> = Mutex::new(());

/// Serviço PAM do servidor próprio. A confirmação de senha no `everydeskctl` usa o mesmo, para valer
/// a mesma política de senha, bloqueio e expiração da entrada pela rede.
pub const RDP_SERVICE: &str = "everydesk-rdp";

#[derive(Debug, Clone, Copy)]
pub struct PamCheck<'a> {
    /// Serviço em `/etc/pam.d`.
    pub service: &'a str,
    pub user: &'a str,
    /// Endereço do cliente (`PAM_RHOST`): o `pam_everydesk` não trata login remoto como retomada
    /// presencial, e o audit registra a origem.
    pub rhost: Option<&'a str>,
    /// Diretório no lugar de `/etc/pam.d` (`pam_start_confdir`), para testes.
    pub confdir: Option<&'a Path>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Start,
    Authenticate,
    Account,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Start => "início",
            Self::Authenticate => "autenticação",
            Self::Account => "conta",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PamError {
    /// Senha errada, conta inexistente, bloqueada ou expirada.
    #[error("o PAM recusou na fase de {stage}: {message}")]
    Refused {
        stage: Stage,
        code: i32,
        message: String,
    },
    /// A pilha não decidiu: módulo ausente, configuração inválida ou falha do sistema.
    #[error("o PAM falhou na fase de {stage}: {message}")]
    Failed {
        stage: Stage,
        code: i32,
        message: String,
    },
    #[error("{0} com caractere NUL")]
    InvalidArgument(&'static str),
}

/// Bloqueia a thread enquanto a pilha roda (o `pam_unix` atrasa a resposta errada em segundos):
/// em código assíncrono, chamar dentro de `spawn_blocking`.
pub fn verify_password(check: &PamCheck<'_>, password: &str) -> Result<(), PamError> {
    // Senha vazia nunca entra, mesmo numa pilha que a aceite.
    if password.is_empty() {
        return Err(PamError::Refused {
            stage: Stage::Authenticate,
            code: PAM_AUTH_ERR,
            message: "senha vazia".to_owned(),
        });
    }
    let service = c_string(check.service.as_bytes(), "serviço")?;
    let user = c_string(check.user.as_bytes(), "usuário")?;
    let rhost = check
        .rhost
        .map(|host| c_string(host.as_bytes(), "endereço remoto"))
        .transpose()?;
    let confdir = check
        .confdir
        .map(|dir| c_string(dir.as_os_str().as_bytes(), "diretório do PAM"))
        .transpose()?;
    let mut password_c = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    password_c.extend_from_slice(password.as_bytes());
    if password_c.contains(&0) {
        return Err(PamError::InvalidArgument("senha"));
    }
    password_c.push(0);
    let conversation = Conversation {
        password: password_c,
    };
    let conv = PamConv {
        conv: converse,
        appdata_ptr: ptr::from_ref(&conversation).cast_mut().cast(),
    };

    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut raw = ptr::null_mut();
    // SAFETY: strings C terminadas em NUL e `conv` válidos durante a chamada (a libpam copia o
    // `pam_conv`); `appdata_ptr` aponta para `conversation`, que vive além do `pam_end` do `Handle`.
    let rc = unsafe {
        match &confdir {
            Some(dir) => pam_start_confdir(
                service.as_ptr(),
                user.as_ptr(),
                &conv,
                dir.as_ptr(),
                &mut raw,
            ),
            None => pam_start(service.as_ptr(), user.as_ptr(), &conv, &mut raw),
        }
    };
    if rc != PAM_SUCCESS || raw.is_null() {
        return Err(error(Stage::Start, ptr::null_mut(), rc));
    }
    let mut handle = Handle { raw, status: rc };
    if let Some(rhost) = &rhost {
        // SAFETY: handle aberto acima; a libpam copia a string.
        let rc = unsafe { pam_set_item(handle.raw, PAM_RHOST, rhost.as_ptr().cast()) };
        handle.check(Stage::Start, rc)?;
    }
    // SAFETY: handle aberto acima; a conversa responde com a senha guardada em `conversation`.
    let rc = unsafe { pam_authenticate(handle.raw, FLAGS) };
    handle.check(Stage::Authenticate, rc)?;
    // SAFETY: idem.
    let rc = unsafe { pam_acct_mgmt(handle.raw, FLAGS) };
    handle.check(Stage::Account, rc)
}

/// Hash NT: MD4 da senha em UTF-16LE, o que o Windows guarda no SAM e o NTLM usa como chave.
pub fn nt_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let utf16 = Zeroizing::new(
        password
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>(),
    );
    let mut digest = md4::Md4::digest(utf16.as_slice());
    let mut hash = Zeroizing::new([0u8; 16]);
    hash.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    hash
}

/// O NTProofStr e o cabeçalho fixo do blob do cliente (MS-NLMP 2.2.2.7). A resposta NTLMv1 tem 24
/// bytes.
const NTLM_V2_RESPONSE_MIN: usize = 16 + 28;

/// Conferência da resposta NTLMv2 com o hash NT (MS-NLMP 3.3.2), como o controlador de domínio faz
/// para o servidor membro: confere o NTProofStr e devolve só a SessionBaseKey. Com ela o servidor
/// termina o NTLM, e ela não revela o hash nem serve a outra sessão. `user` e `domain` são os da
/// mensagem AUTHENTICATE, como o cliente os usou.
pub fn ntlm_v2_session_key(
    hash: &[u8; 16],
    user: &str,
    domain: &str,
    server_challenge: &[u8; 8],
    nt_response: &[u8],
) -> Option<Zeroizing<[u8; 16]>> {
    if nt_response.len() < NTLM_V2_RESPONSE_MIN {
        return None;
    }
    let (proof, blob) = nt_response.split_at(16);
    let identity = Zeroizing::new(
        upcase_utf16(user)
            .chain(domain.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>(),
    );
    // NTOWFv2: vale como senha para esta conta e este domínio.
    let response_key = hmac_md5(hash, &[&identity]);
    let mut mac = HmacMd5::new_from_slice(response_key.as_slice())
        .expect("HMAC aceita chave de qualquer tamanho");
    mac.update(server_challenge);
    mac.update(blob);
    mac.verify_slice(proof).ok()?;
    Some(hmac_md5(response_key.as_slice(), &[proof]))
}

/// Maiúsculas como as do `RtlUpcaseUnicodeString`, com que o Windows monta o NTOWFv2: uma unidade UTF-16
/// por outra. O `to_uppercase` usa o mapeamento completo, que muda o tamanho ("ß" vira "SS") e mexe fora
/// do plano básico, e a resposta de quem tem um nome assim nunca conferiria.
fn upcase_utf16(text: &str) -> impl Iterator<Item = u16> + '_ {
    text.chars().flat_map(|c| {
        let mut upper = c.to_uppercase();
        let simple = match (upper.next(), upper.next()) {
            (Some(u), None) if c.len_utf16() == 1 && u.len_utf16() == 1 => u,
            _ => c,
        };
        let mut units = [0; 2];
        let len = simple.encode_utf16(&mut units).len();
        units.into_iter().take(len)
    })
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC aceita chave de qualquer tamanho");
    for part in parts {
        mac.update(part);
    }
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn c_string(bytes: &[u8], what: &'static str) -> Result<CString, PamError> {
    CString::new(bytes).map_err(|_| PamError::InvalidArgument(what))
}

struct Handle {
    raw: *mut PamHandle,
    /// Último resultado, que o `pam_end` repassa aos módulos.
    status: c_int,
}

impl Handle {
    fn check(&mut self, stage: Stage, rc: c_int) -> Result<(), PamError> {
        self.status = rc;
        if rc == PAM_SUCCESS {
            Ok(())
        } else {
            Err(error(stage, self.raw, rc))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: handle do `pam_start`, encerrado uma única vez.
        unsafe { pam_end(self.raw, self.status) };
    }
}

fn error(stage: Stage, handle: *mut PamHandle, code: c_int) -> PamError {
    // SAFETY: a Linux-PAM ignora o handle e devolve texto estático, que não se libera.
    let text = unsafe { pam_strerror(handle, code) };
    let message = if text.is_null() {
        format!("código {code}")
    } else {
        // SAFETY: string C terminada em NUL, ver acima.
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    };
    match code {
        PAM_PERM_DENIED
        | PAM_AUTH_ERR
        | PAM_CRED_INSUFFICIENT
        | PAM_USER_UNKNOWN
        | PAM_MAXTRIES
        | PAM_NEW_AUTHTOK_REQD
        | PAM_ACCT_EXPIRED
        | PAM_CRED_EXPIRED
        | PAM_AUTHTOK_EXPIRED => PamError::Refused {
            stage,
            code,
            message,
        },
        _ => PamError::Failed {
            stage,
            code,
            message,
        },
    }
}

struct Conversation {
    /// Senha terminada em NUL.
    password: Zeroizing<Vec<u8>>,
}

/// Responde só a pedido de senha sem eco. Aviso e erro dos módulos ficam sem resposta (ninguém os
/// lê aqui); qualquer outra pergunta, como código com eco, encerra a conversa.
unsafe extern "C" fn converse(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    // Pânico não atravessa a fronteira C.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: argumentos da libpam, no contrato de `answer`.
        unsafe { answer(num_msg, msg, resp, appdata) }
    }))
    .unwrap_or(PAM_CONV_ERR)
}

/// # Safety
/// `msg` aponta para `num_msg` ponteiros de mensagem (convenção da Linux-PAM), `resp` é gravável e
/// `appdata` é a `Conversation` de `verify_password`, viva durante a chamada.
unsafe fn answer(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    let Ok(count) = usize::try_from(num_msg) else {
        return PAM_CONV_ERR;
    };
    if count == 0 || count > PAM_MAX_NUM_MSG || msg.is_null() || resp.is_null() || appdata.is_null()
    {
        return PAM_CONV_ERR;
    }
    // SAFETY: contrato da função.
    let password = unsafe { &(*appdata.cast::<Conversation>()).password };
    // calloc: posição sem resposta fica NULL. A libpam libera o vetor e as respostas com free().
    // SAFETY: tamanho e quantidade válidos; o resultado é conferido abaixo.
    let replies = unsafe { libc::calloc(count, size_of::<PamResponse>()) }.cast::<PamResponse>();
    if replies.is_null() {
        return PAM_BUF_ERR;
    }
    for i in 0..count {
        // SAFETY: `i < num_msg`, contrato da função.
        let message = unsafe { *msg.add(i) };
        let style = if message.is_null() {
            -1
        } else {
            // SAFETY: mensagem da libpam, válida durante a chamada.
            unsafe { (*message).msg_style }
        };
        match style {
            PAM_PROMPT_ECHO_OFF => {
                // SAFETY: tamanho válido; o resultado é conferido abaixo.
                let copy = unsafe { libc::malloc(password.len()) }.cast::<u8>();
                if copy.is_null() {
                    // SAFETY: vetor do calloc acima, com `count` posições.
                    unsafe { free_replies(replies, count) };
                    return PAM_BUF_ERR;
                }
                // SAFETY: `copy` tem `password.len()` bytes; `replies` tem `count` posições.
                unsafe {
                    ptr::copy_nonoverlapping(password.as_ptr(), copy, password.len());
                    (*replies.add(i)).resp = copy.cast();
                }
            }
            PAM_ERROR_MSG | PAM_TEXT_INFO => {}
            _ => {
                // SAFETY: vetor do calloc acima, com `count` posições.
                unsafe { free_replies(replies, count) };
                return PAM_CONV_ERR;
            }
        }
    }
    // SAFETY: contrato da função.
    unsafe { *resp = replies };
    PAM_SUCCESS
}

/// # Safety
/// `replies` veio do `calloc` de `answer`, com `count` posições.
unsafe fn free_replies(replies: *mut PamResponse, count: usize) {
    for i in 0..count {
        // SAFETY: contrato da função.
        let text = unsafe { (*replies.add(i)).resp };
        if !text.is_null() {
            // A senha não volta ao alocador sem ser apagada.
            // SAFETY: resposta do malloc em `answer`, terminada em NUL.
            unsafe {
                let len = libc::strlen(text);
                std::slice::from_raw_parts_mut(text.cast::<u8>(), len).zeroize();
                libc::free(text.cast());
            }
        }
    }
    // SAFETY: contrato da função.
    unsafe { libc::free(replies.cast()) };
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const SERVICE: &str = "everydesk-teste";

    fn stack(dir: &Path, lines: &str) {
        fs::write(dir.join(SERVICE), lines).unwrap();
    }

    fn check<'a>(dir: &'a Path, rhost: Option<&'a str>) -> PamCheck<'a> {
        PamCheck {
            service: SERVICE,
            user: "laboratorio",
            rhost,
            confdir: Some(dir),
        }
    }

    #[test]
    fn permissive_stack_accepts() {
        let dir = tempfile::tempdir().unwrap();
        stack(
            dir.path(),
            "auth required pam_permit.so\naccount required pam_permit.so\n",
        );
        verify_password(&check(dir.path(), None), "qualquer").unwrap();
    }

    #[test]
    fn denied_authentication_is_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        stack(
            dir.path(),
            "auth required pam_deny.so\naccount required pam_permit.so\n",
        );
        let err = verify_password(&check(dir.path(), None), "qualquer").unwrap_err();
        assert!(
            matches!(
                err,
                PamError::Refused {
                    stage: Stage::Authenticate,
                    code: PAM_AUTH_ERR,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn blocked_account_is_refused_after_right_password() {
        let dir = tempfile::tempdir().unwrap();
        stack(
            dir.path(),
            "auth required pam_permit.so\naccount required pam_deny.so\n",
        );
        let err = verify_password(&check(dir.path(), None), "qualquer").unwrap_err();
        assert!(
            matches!(
                err,
                PamError::Refused {
                    stage: Stage::Account,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn empty_password_never_reaches_the_stack() {
        let dir = tempfile::tempdir().unwrap();
        stack(
            dir.path(),
            "auth required pam_permit.so\naccount required pam_permit.so\n",
        );
        let err = verify_password(&check(dir.path(), None), "").unwrap_err();
        assert!(matches!(err, PamError::Refused { .. }), "{err:?}");
        assert!(matches!(
            verify_password(&check(dir.path(), None), "a\0b"),
            Err(PamError::InvalidArgument("senha"))
        ));
    }

    /// O `pam_exec` pede a senha pela conversa e a entrega ao script, que confere também o usuário
    /// e o `PAM_RHOST`.
    #[test]
    fn conversation_delivers_password_user_and_rhost() {
        let dir = tempfile::tempdir().unwrap();
        let expected = dir.path().join("esperada");
        fs::write(&expected, "senha certa").unwrap();
        let script = dir.path().join("confere.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$PAM_USER\" = laboratorio ] && [ \"$PAM_RHOST\" = 192.0.2.7 ] && \
                 [ \"$(tr -d '\\000')\" = \"$(cat '{}')\" ]\n",
                expected.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        stack(
            dir.path(),
            &format!(
                "auth required pam_exec.so expose_authtok quiet {}\naccount required pam_permit.so\n",
                script.display()
            ),
        );
        verify_password(&check(dir.path(), Some("192.0.2.7")), "senha certa").unwrap();
        assert!(verify_password(&check(dir.path(), Some("192.0.2.7")), "senha errada").is_err());
        assert!(verify_password(&check(dir.path(), Some("198.51.100.1")), "senha certa").is_err());
    }

    #[test]
    fn nt_hash_matches_known_values() {
        // Valores de referência do NTLM (MS-NLMP) e o do teste do servidor próprio, conferido com
        // `iconv -t UTF-16LE | openssl dgst -md4`.
        let hex = |p: &str| {
            nt_hash(p)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        assert_eq!(hex("Password"), "a4f49c406510bdcab6824ee7c30fd852");
        assert_eq!(hex("senha"), "90eb12753d51c7c3ee2fe10fe224592f");
        assert_eq!(hex(""), "31d6cfe0d16ae931b73c59d7e0c089c0");
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Resposta NTLMv2 do MS-NLMP 4.2.4: usuário "User", domínio "Domain", senha "Password", desafio do
    /// cliente aa..aa, hora zero e, no blob, os nomes NetBIOS do domínio e do servidor.
    fn specification_response() -> Vec<u8> {
        let mut response = vec![
            0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef,
            0x6a, 0x1c,
        ];
        response.extend([0x01, 0x01, 0, 0, 0, 0, 0, 0]);
        response.extend([0; 8]);
        response.extend([0xaa; 8]);
        response.extend([0; 4]);
        response.extend([0x02, 0x00, 0x0c, 0x00]);
        response.extend(utf16le("Domain"));
        response.extend([0x01, 0x00, 0x0c, 0x00]);
        response.extend(utf16le("Server"));
        response.extend([0; 4]);
        response.extend([0; 4]);
        response
    }

    #[test]
    fn ntlm_v2_matches_the_specification() {
        const CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hash = nt_hash("Password");
        let response = specification_response();
        let verify = |hash: &[u8; 16], user, domain, challenge, response: &[u8]| {
            ntlm_v2_session_key(hash, user, domain, challenge, response)
        };

        let key = verify(&hash, "User", "Domain", &CHALLENGE, &response)
            .expect("a resposta da especificação");
        assert_eq!(
            *key,
            [
                0x8d, 0xe4, 0x0c, 0xca, 0xdb, 0xc1, 0x4a, 0x82, 0xf1, 0x5c, 0xb0, 0xad, 0x0d, 0xe9,
                0x5c, 0xa3
            ]
        );
        // O usuário entra em maiúsculas, como no cliente; o domínio, como veio.
        assert!(verify(&hash, "user", "Domain", &CHALLENGE, &response).is_some());
        assert!(verify(&hash, "User", "DOMAIN", &CHALLENGE, &response).is_none());
        assert!(
            verify(
                &nt_hash("password"),
                "User",
                "Domain",
                &CHALLENGE,
                &response
            )
            .is_none()
        );
        let mut other = CHALLENGE;
        other[7] ^= 1;
        assert!(verify(&hash, "User", "Domain", &other, &response).is_none());
        for at in [0, 15, 16, 40, response.len() - 1] {
            let mut altered = response.clone();
            altered[at] ^= 1;
            assert!(
                verify(&hash, "User", "Domain", &CHALLENGE, &altered).is_none(),
                "byte {at}"
            );
        }
        // NTLMv1 (24 bytes) e o blob sem o cabeçalho inteiro.
        assert!(verify(&hash, "User", "Domain", &CHALLENGE, &response[..24]).is_none());
        assert!(verify(&hash, "User", "Domain", &CHALLENGE, &response[..43]).is_none());
    }

    /// A resposta como o cliente Windows a monta, com o nome já na maiúscula dele.
    fn client_response(hash: &[u8; 16], upper_user: &str, challenge: &[u8; 8]) -> Vec<u8> {
        let response = specification_response();
        let blob = &response[16..];
        let identity = [utf16le(upper_user), utf16le("Domain")].concat();
        let key = hmac_md5(hash, &[&identity]);
        let proof = hmac_md5(key.as_slice(), &[challenge, blob]);
        [proof.as_slice(), blob].concat()
    }

    #[test]
    fn user_goes_upper_case_one_utf16_unit_at_a_time_like_windows() {
        const CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hash = nt_hash("Password");
        // "ß" não tem maiúscula de um caractere: o Windows o mantém, e o mapeamento completo faria "SS".
        // Fora do plano básico, cada metade do par substituto fica como está.
        for (typed, upper) in [
            ("joão", "JOÃO"),
            ("straße", "STRAßE"),
            ("\u{10428}x", "\u{10428}X"),
        ] {
            let response = client_response(&hash, upper, &CHALLENGE);
            assert!(
                ntlm_v2_session_key(&hash, typed, "Domain", &CHALLENGE, &response).is_some(),
                "{typed}"
            );
        }
    }

    #[test]
    fn missing_stack_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let err = verify_password(&check(dir.path(), None), "qualquer").unwrap_err();
        // Configuração ausente é falha da pilha, não senha errada: o log mostra a causa certa.
        assert!(matches!(err, PamError::Failed { .. }), "{err:?}");
    }
}
