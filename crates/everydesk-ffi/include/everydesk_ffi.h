/* ABI C da libeverydesk_ffi (crates/everydesk-ffi/src/capi.rs). Mantida à mão porque são poucas
 * funções e o teste `header_matches_abi` do crate confere os nomes; mudar uma assinatura exige
 * subir ED_ABI_VERSION nos dois lados. */
#ifndef EVERYDESK_FFI_H
#define EVERYDESK_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ED_ABI_VERSION 1

typedef struct EdPixelBuffer {
  const uint8_t* data; /* RGBA, width * height * 4 bytes, linhas contíguas */
  uint32_t width;
  uint32_t height;
  uint64_t seq;
} EdPixelBuffer;

typedef struct EdFrameInfo {
  uint32_t width;
  uint32_t height;
  uint32_t stride;
  uint64_t seq;
} EdFrameInfo;

uint32_t ed_abi_version(void);

/* JSON {"method": "...", "args": {...}} -> {"ok": ...} | {"error": {"code", "message"}}.
 * A resposta deve ser liberada com ed_string_free. */
char* ed_call(const char* request);
char* ed_poll_events(uint32_t max, uint32_t timeout_ms);
void ed_string_free(char* value);

/* Textura: open ao registrar, release quando o motor gráfico terminou de usar o último buffer,
 * acquire na thread de rasterização, close depois de cancelar o registro. */
int32_t ed_texture_open(uint64_t connection_id);
int32_t ed_texture_acquire(uint64_t connection_id, EdPixelBuffer* out);
void ed_texture_release(uint64_t connection_id);
void ed_texture_close(uint64_t connection_id);

/* Caminho lento (sem textura nativa): cópia BGRA da superfície inteira. 1 copiado, 0 sem quadro,
   -1 com dst nulo ou pequeno (tamanho em info). */
int32_t ed_frame_copy(uint64_t connection_id, uint8_t* dst, size_t dst_len, EdFrameInfo* info);

#ifdef __cplusplus
}
#endif

#endif
