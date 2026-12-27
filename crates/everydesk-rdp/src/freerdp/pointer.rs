//! Cursor do host (MS-RDPBCGR 2.2.9.1.1.4). O cache de ponteiros do FreeRDP chama estes callbacks a
//! cada ponteiro novo, em cache ou do sistema, e a imagem segue para a UI como cursor do sistema.

use std::ptr;

use freerdp_sys as sys;

use super::context::shared_of;
use crate::{CursorImage, RemoteCursor};

const TRUE: sys::BOOL = 1;
const FALSE: sys::BOOL = 0;

/// O FreeRDP aloca cada ponteiro com o tamanho do protótipo e zera o que passa do `rdpPointer`.
#[repr(C)]
struct EdPointer {
    base: sys::rdpPointer,
    /// Imagem convertida no `New`; nula quando a conversão falhou.
    image: *mut CursorImage,
}

/// # Safety
/// `context` é o contexto vivo da sessão, já com o GDI iniciado.
pub(super) unsafe fn register(context: *mut sys::rdpContext) {
    let prototype = sys::rdpPointer {
        size: size_of::<EdPointer>(),
        New: Some(pointer_new),
        Free: Some(pointer_free),
        Set: Some(pointer_set),
        SetNull: Some(pointer_set_null),
        SetDefault: Some(pointer_set_default),
        SetPosition: Some(pointer_set_position),
        ..Default::default()
    };
    // SAFETY: o FreeRDP copia o protótipo para o módulo gráfico do contexto.
    unsafe { sys::graphics_register_pointer((*context).graphics, &raw const prototype) };
}

unsafe extern "C" fn pointer_new(
    context: *mut sys::rdpContext,
    pointer: *mut sys::rdpPointer,
) -> sys::BOOL {
    if context.is_null() || pointer.is_null() {
        return TRUE;
    }
    // SAFETY: ponteiro recém-alocado pelo FreeRDP com o tamanho de `EdPointer`, máscaras com os
    // tamanhos que ele declara e contexto vivo durante o callback.
    unsafe {
        if let Some(image) = convert(context, &*pointer) {
            (*pointer.cast::<EdPointer>()).image = Box::into_raw(Box::new(image));
        }
    }
    // Recusar derrubaria a sessão; sem imagem, o `Set` mostra o cursor padrão.
    TRUE
}

/// # Safety
/// Máscaras de `lengthXorMask` e `lengthAndMask` bytes e GDI iniciado no contexto.
unsafe fn convert(context: *mut sys::rdpContext, pointer: &sys::rdpPointer) -> Option<CursorImage> {
    let width = u16::try_from(pointer.width).ok()?;
    let height = u16::try_from(pointer.height).ok()?;
    // Antes de alocar: o tamanho vem do host.
    if width > CursorImage::MAX_SIDE || height > CursorImage::MAX_SIDE {
        return None;
    }
    let mut pixels = vec![0_u8; usize::from(width) * usize::from(height) * 4];
    // SAFETY: `pixels` tem `width * height` pixels BGRA de 4 bytes; o resto vem do chamador.
    let converted = unsafe {
        let gdi = (*context).gdi;
        let palette = if gdi.is_null() {
            ptr::null()
        } else {
            &raw const (*gdi).palette
        };
        sys::freerdp_image_copy_from_pointer_data(
            pixels.as_mut_ptr(),
            sys::PIXEL_FORMAT_BGRA32,
            pointer.width * 4,
            0,
            0,
            pointer.width,
            pointer.height,
            pointer.xorMaskData,
            pointer.lengthXorMask,
            pointer.andMaskData,
            pointer.lengthAndMask,
            pointer.xorBpp,
            palette,
        )
    };
    if converted == FALSE {
        return None;
    }
    let hotspot = (
        u16::try_from(pointer.xPos).unwrap_or(u16::MAX),
        u16::try_from(pointer.yPos).unwrap_or(u16::MAX),
    );
    CursorImage::new(width, height, hotspot, pixels)
}

unsafe extern "C" fn pointer_free(_context: *mut sys::rdpContext, pointer: *mut sys::rdpPointer) {
    if pointer.is_null() {
        return;
    }
    // SAFETY: a imagem, quando existe, veio do `Box::into_raw` do `New` e só é liberada aqui.
    unsafe {
        let image = ptr::replace(
            &raw mut (*pointer.cast::<EdPointer>()).image,
            ptr::null_mut(),
        );
        if !image.is_null() {
            drop(Box::from_raw(image));
        }
    }
}

unsafe extern "C" fn pointer_set(
    context: *mut sys::rdpContext,
    pointer: *mut sys::rdpPointer,
) -> sys::BOOL {
    if pointer.is_null() {
        return TRUE;
    }
    // SAFETY: ponteiro do cache do FreeRDP e contexto vivos durante o callback.
    unsafe {
        let cursor = match (*pointer.cast::<EdPointer>()).image.as_ref() {
            Some(image) => RemoteCursor::Image(image.clone()),
            // Ponteiro vazio é como o host esconde o cursor.
            None if (*pointer).width == 0 || (*pointer).height == 0 => RemoteCursor::Hidden,
            None => RemoteCursor::Default,
        };
        emit(context, cursor);
    }
    TRUE
}

unsafe extern "C" fn pointer_set_null(context: *mut sys::rdpContext) -> sys::BOOL {
    // SAFETY: contexto vivo durante o callback.
    unsafe { emit(context, RemoteCursor::Hidden) };
    TRUE
}

unsafe extern "C" fn pointer_set_default(context: *mut sys::rdpContext) -> sys::BOOL {
    // SAFETY: contexto vivo durante o callback.
    unsafe { emit(context, RemoteCursor::Default) };
    TRUE
}

/// O host pediu para mover o cursor; o mouse local não é movido por ordem dele.
unsafe extern "C" fn pointer_set_position(
    _context: *mut sys::rdpContext,
    _x: sys::UINT32,
    _y: sys::UINT32,
) -> sys::BOOL {
    TRUE
}

/// # Safety
/// `context` é nulo ou o contexto vivo da sessão.
unsafe fn emit(context: *mut sys::rdpContext, cursor: RemoteCursor) {
    // SAFETY: garantido pelo chamador.
    if let Some(shared) = unsafe { shared_of(context) } {
        shared.cb.on_cursor(cursor);
    }
}
