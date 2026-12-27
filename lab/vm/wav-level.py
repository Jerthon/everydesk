#!/usr/bin/env python3
"""Nível do áudio que a VM mandou para os "alto-falantes físicos" (-audiodev wav).

Uso: wav-level.py <arquivo.wav> [--from-byte N]
Imprime JSON com amostras, pico e RMS (escala 0..1). Prova silêncio físico (I-4) durante a sessão
privada: o áudio da sessão deve ir só para o canal RDP.

O QEMU só corrige os tamanhos do cabeçalho ao fechar o arquivo; com a VM ligada eles valem 0. Por isso
o cabeçalho é lido à mão e as amostras vão do fim do cabeçalho até o fim do arquivo.
"""
import array
import json
import struct
import sys


def main():
    path = sys.argv[1]
    start = int(sys.argv[sys.argv.index("--from-byte") + 1]) if "--from-byte" in sys.argv else 0
    data = open(path, "rb").read()
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        print(json.dumps({"erro": "não é WAV", "bytes": len(data)}))
        return
    pos, width, header_end = 12, 2, None
    while pos + 8 <= len(data):
        cid, size = data[pos:pos + 4], struct.unpack("<I", data[pos + 4:pos + 8])[0]
        if cid == b"fmt ":
            width = struct.unpack("<H", data[pos + 22:pos + 24])[0] // 8
            pos += 8 + size
        elif cid == b"data":
            header_end = pos + 8
            break
        else:
            pos += 8 + size
    if header_end is None or width != 2:
        print(json.dumps({"erro": "formato não suportado", "largura": width}))
        return
    pcm = data[max(header_end, start):]
    samples = array.array("h")
    samples.frombytes(pcm[: len(pcm) - len(pcm) % 2])
    if not samples:
        print(json.dumps({"amostras": 0, "pico": 0.0, "rms": 0.0}))
        return
    peak = max(abs(s) for s in samples) / 32768
    rms = (sum(s * s for s in samples) / len(samples)) ** 0.5 / 32768
    print(json.dumps({"amostras": len(samples), "pico": round(peak, 5), "rms": round(rms, 6)}))


if __name__ == "__main__":
    main()
