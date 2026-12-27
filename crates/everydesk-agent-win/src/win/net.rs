//! FFI com iphlpapi/kernel32: quem escuta numa porta TCP e o nome do executável dono.

use std::mem::{offset_of, size_of, size_of_val};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// A tabela pode crescer entre a consulta do tamanho e a leitura; algumas tentativas bastam.
const ATTEMPTS: usize = 4;
const IMAGE_CAPACITY: usize = 1024;
/// PID 4 é o kernel (ex.: listeners do HTTP.sys) e não tem imagem consultável.
const SYSTEM_PID: u32 = 4;

pub fn tcp_listeners(port: u16) -> Result<Vec<(IpAddr, u32)>, String> {
    let mut listeners = Vec::new();

    let table = listener_table(AF_INET)?;
    let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    for row in rows::<MIB_TCPROW_OWNER_PID>(&table, offset) {
        if local_port(row.dwLocalPort) == port {
            let address = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            listeners.push((IpAddr::V4(address), row.dwOwningPid));
        }
    }

    let table = listener_table(AF_INET6)?;
    let offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    for row in rows::<MIB_TCP6ROW_OWNER_PID>(&table, offset) {
        if local_port(row.dwLocalPort) == port {
            let address = Ipv6Addr::from(row.ucLocalAddr);
            listeners.push((IpAddr::V6(address), row.dwOwningPid));
        }
    }
    Ok(listeners)
}

/// A porta vem em ordem de rede nos dois primeiros bytes do DWORD.
fn local_port(raw: u32) -> u16 {
    let bytes = raw.to_ne_bytes();
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// Buffer de `u32` para respeitar o alinhamento das estruturas `MIB_*`.
fn listener_table(family: u16) -> Result<Vec<u32>, String> {
    let mut required: u32 = 0;
    for _ in 0..ATTEMPTS {
        let mut buffer = vec![0u32; (required as usize).div_ceil(size_of::<u32>())];
        let mut capacity = u32::try_from(buffer.len() * size_of::<u32>())
            .map_err(|_| "tabela TCP grande demais".to_owned())?;
        let pointer = if buffer.is_empty() {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr().cast()
        };
        // SAFETY: `pointer` é nulo com capacidade 0 (forma documentada de obter o tamanho
        // necessário) ou aponta para `capacity` bytes graváveis; a API não escreve além disso.
        let status = unsafe {
            GetExtendedTcpTable(
                pointer,
                &mut capacity,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match status {
            NO_ERROR => return Ok(buffer),
            ERROR_INSUFFICIENT_BUFFER => required = capacity,
            other => return Err(format!("GetExtendedTcpTable falhou (erro Win32 {other})")),
        }
    }
    Err("a tabela TCP mudou de tamanho repetidamente".to_owned())
}

fn rows<T: Copy>(table: &[u32], rows_offset: usize) -> Vec<T> {
    let Some(&declared) = table.first() else {
        return Vec::new();
    };
    let bytes = size_of_val(table);
    // Nunca confiar só na contagem declarada: ler apenas o que cabe no buffer recebido.
    let count = (declared as usize).min(bytes.saturating_sub(rows_offset) / size_of::<T>());
    let base = table.as_ptr().cast::<u8>();
    (0..count)
        .map(|index| {
            // SAFETY: `rows_offset + (index + 1) * size_of::<T>() <= bytes` pelo limite acima, e a
            // leitura não alinhada dispensa supor o alinhamento de `T`.
            unsafe {
                base.add(rows_offset + index * size_of::<T>())
                    .cast::<T>()
                    .read_unaligned()
            }
        })
        .collect()
}

pub fn process_image_name(pid: u32) -> Option<String> {
    if pid == SYSTEM_PID {
        return Some("System".to_owned());
    }
    // SAFETY: OpenProcess não acessa memória do chamador; o handle é fechado logo abaixo.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = [0u16; IMAGE_CAPACITY];
    let mut len = IMAGE_CAPACITY as u32;
    // SAFETY: `buffer` comporta `len` u16 e a API atualiza `len` com o total escrito, sem o nulo.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len)
    };
    // SAFETY: `handle` veio de um OpenProcess bem-sucedido e é fechado uma única vez.
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    let path = String::from_utf16_lossy(buffer.get(..len as usize)?);
    // Só o nome do executável: o caminho pode revelar o perfil do usuário (minimização de dados).
    path.rsplit('\\').next().map(str::to_owned)
}
