//! FFI com advapi32/netapi32: membros de grupos locais por SID, grupos efetivos de uma conta e
//! titulares dos direitos de logon remoto. Só leitura; nomes de conta não saem daqui, só SIDs.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, NTSTATUS, STATUS_NO_MORE_ENTRIES};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_Success,
    NetApiBufferFree, NetLocalGroupGetMembers, NetUserGetLocalGroups,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_ENUMERATION_INFORMATION, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose,
    LsaEnumerateAccountsWithUserRight, LsaFreeMemory, LsaNtStatusToWinError, LsaOpenPolicy,
    POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::core::PWSTR;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// # Safety
/// `text` precisa apontar para uma string UTF-16 terminada em zero.
unsafe fn from_wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: a string termina em zero, garantido pela API que a devolveu.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` posições válidas, contadas acima.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

fn os_error(context: &str) -> String {
    format!("{context}: {}", io::Error::last_os_error())
}

fn net_error(context: &str, status: u32) -> String {
    let code = i32::try_from(status).unwrap_or(i32::MAX);
    format!("{context}: {}", io::Error::from_raw_os_error(code))
}

fn nt_error(context: &str, status: NTSTATUS) -> String {
    // SAFETY: conversão pura de código, sem ponteiros.
    let code = unsafe { LsaNtStatusToWinError(status) };
    net_error(context, code)
}

fn sid_to_string(sid: PSID) -> Result<String, String> {
    let mut text: PWSTR = ptr::null_mut();
    // SAFETY: `sid` é um SID válido; a API aloca `text`, liberado com LocalFree.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(os_error("converter SID"));
    }
    // SAFETY: `text` é a string terminada em zero alocada acima.
    let value = unsafe { from_wide(text) };
    // SAFETY: liberar o buffer da própria API, uma única vez.
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

/// Nome do grupo no idioma do Windows (ex.: "Usuários da área de trabalho remota").
fn local_name_of_sid(sid_text: &str) -> Result<String, String> {
    let wide_sid = wide(sid_text);
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: string terminada em zero; a API aloca `sid`, liberado com LocalFree.
    if unsafe { ConvertStringSidToSidW(wide_sid.as_ptr(), &mut sid) } == 0 {
        return Err(os_error("interpretar SID"));
    }
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: primeira chamada só consulta os tamanhos (buffers nulos).
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        )
    };
    let result = if name_len == 0 {
        Err(os_error("consultar o nome do grupo"))
    } else {
        let mut name = vec![0u16; name_len as usize];
        let mut domain = vec![0u16; domain_len.max(1) as usize];
        // SAFETY: buffers com os tamanhos informados pela consulta anterior.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        };
        if ok == 0 {
            Err(os_error("consultar o nome do grupo"))
        } else {
            Ok(String::from_utf16_lossy(&name[..name_len as usize]))
        }
    };
    // SAFETY: `sid` foi alocado por ConvertStringSidToSidW.
    unsafe { LocalFree(sid) };
    result
}

/// Quantidade de membros diretos do grupo local identificado pelo SID.
pub fn local_group_member_count(sid_text: &str) -> Result<usize, String> {
    let group = wide(&local_name_of_sid(sid_text)?);
    let mut buffer: *mut u8 = ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let mut resume = 0usize;
    // SAFETY: nível 0 só devolve SIDs; o buffer é liberado com NetApiBufferFree.
    let status = unsafe {
        NetLocalGroupGetMembers(
            ptr::null(),
            group.as_ptr(),
            0,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            &mut resume,
        )
    };
    if !buffer.is_null() {
        // SAFETY: buffer alocado pela própria API.
        unsafe { NetApiBufferFree(buffer.cast()) };
    }
    if status != NERR_Success {
        return Err(net_error("listar membros do grupo", status));
    }
    Ok(total as usize)
}

/// SID da conta (`DOMINIO\usuario`, `usuario@dominio` ou conta local).
pub fn account_sid(account: &str) -> Result<String, String> {
    let name = wide(account);
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: primeira chamada só consulta os tamanhos.
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        )
    };
    if sid_len == 0 {
        return Err(os_error("resolver a conta"));
    }
    // Vec<u32> garante o alinhamento de 4 bytes que a estrutura SID exige.
    let mut sid = vec![0u32; (sid_len as usize).div_ceil(size_of::<u32>())];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: buffers com os tamanhos devolvidos pela consulta anterior.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(os_error("resolver a conta"));
    }
    sid_to_string(sid.as_mut_ptr().cast())
}

/// Grupos locais efetivos da conta, inclusive via grupos de domínio aninhados, como SIDs.
pub fn effective_local_group_sids(account: &str) -> Result<Vec<String>, String> {
    let name = wide(account);
    let mut buffer: *mut u8 = ptr::null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    // SAFETY: nível 0 devolve nomes de grupo; buffer liberado com NetApiBufferFree.
    let status = unsafe {
        NetUserGetLocalGroups(
            ptr::null(),
            name.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    };
    let names: Vec<String> = if status == NERR_Success && !buffer.is_null() {
        // SAFETY: a API devolveu `read` estruturas contíguas no buffer.
        let entries = unsafe {
            std::slice::from_raw_parts(buffer.cast::<LOCALGROUP_USERS_INFO_0>(), read as usize)
        };
        entries
            .iter()
            // SAFETY: cada nome é string terminada em zero dentro do buffer da API.
            .map(|entry| unsafe { from_wide(entry.lgrui0_name) })
            .collect()
    } else {
        Vec::new()
    };
    if !buffer.is_null() {
        // SAFETY: buffer alocado pela própria API, já copiado para `names`.
        unsafe { NetApiBufferFree(buffer.cast()) };
    }
    if status != NERR_Success {
        return Err(net_error("listar grupos da conta", status));
    }
    names.iter().map(|group| account_sid(group)).collect()
}

/// SIDs com o direito de usuário indicado. Abrir a política local exige administrador.
pub fn accounts_with_right(right: &str) -> Result<Vec<String>, String> {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<LSA_OBJECT_ATTRIBUTES>()).unwrap_or(0),
        ..Default::default()
    };
    let access = u32::try_from(POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION).unwrap_or(0);
    let mut policy: LSA_HANDLE = 0;
    // SAFETY: atributos zerados com o tamanho correto; o handle é fechado com LsaClose.
    let status = unsafe { LsaOpenPolicy(ptr::null(), &attributes, access, &mut policy) };
    if status != 0 {
        return Err(nt_error("abrir a política local", status));
    }
    let mut text: Vec<u16> = right.encode_utf16().collect();
    let bytes = u16::try_from(text.len() * size_of::<u16>()).unwrap_or(u16::MAX);
    let unicode = LSA_UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: text.as_mut_ptr(),
    };
    let mut buffer: *mut c_void = ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: `unicode` aponta para `text`, vivo até o fim da função.
    let status =
        unsafe { LsaEnumerateAccountsWithUserRight(policy, &unicode, &mut buffer, &mut count) };
    let result = if status == STATUS_NO_MORE_ENTRIES {
        Ok(Vec::new())
    } else if status != 0 {
        Err(nt_error("listar titulares do direito", status))
    } else {
        // SAFETY: a API devolveu `count` estruturas contíguas.
        let entries = unsafe {
            std::slice::from_raw_parts(buffer.cast::<LSA_ENUMERATION_INFORMATION>(), count as usize)
        };
        entries
            .iter()
            .map(|entry| sid_to_string(entry.Sid))
            .collect()
    };
    if !buffer.is_null() {
        // SAFETY: buffer alocado pela LSA.
        unsafe { LsaFreeMemory(buffer) };
    }
    // SAFETY: handle aberto acima.
    unsafe { LsaClose(policy) };
    result
}
