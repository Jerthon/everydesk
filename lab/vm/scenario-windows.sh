#!/usr/bin/env bash
# Cenário T-103/T-140 em VM: cliente EveryDesk contra RDP real do Windows 11 Pro (NLA ligado).
# Prova: (1) certificado verificado antes de qualquer credencial e conferido por canal independente;
# (2) NLA concluído e quadros recebidos; (3) troca de certificado recusada; (4) senha errada falha limpa.
# Uso: scenario-windows.sh <vm> [motor=ironrdp] [binário do cli]
# O cliente roda com --no-vault e diretório de perfis do laboratório: nada toca o chaveiro do usuário.
source "$(dirname "$0")/lib.sh"
load_vm "${1:?nome da VM}"
ENGINE=${2:-ironrdp}
CLI=${3:-$LAB_SRC/../../target/wp-lab/release/everydesk-cli}
OUT=$LAB_DIR/results/windows-$ENGINE
CFG=$LAB_DIR/cli-config-$ENGINE
rm -rf "$OUT" "$CFG"
mkdir -p "$OUT" "$CFG"
ed() { "$CLI" --no-vault --config-dir "$CFG" "$@"; }
# Recusas são resultados esperados do teste: um código de saída diferente de zero não interrompe o roteiro.
set +e

step() { printf '\n== %s\n' "$*"; }
step "impressão do certificado por canal independente (Python ssl)"
python3 -I "$LAB_SRC/rdp-cert.py" 127.0.0.1 "$RDP_PORT" | tee "$OUT/cert-independente.txt"
INDEP=$(sed -n 's/^sha256=//p' "$OUT/cert-independente.txt")

step "perfil"
ed profile add win11 127.0.0.1 --port "$RDP_PORT" --user labuser >/dev/null && echo ok

step "1ª conexão sem fixação: recusa antes da credencial"
ed connect win11 --engine "$ENGINE" --password-stdin --json --timeout 40 \
    < "$VM_DIR/labuser.password" > "$OUT/1-sem-pin.jsonl" 2> "$OUT/1-sem-pin.err"
echo "saída: $?"
grep -o 'SHA-256: *[0-9A-F:]*' "$OUT/1-sem-pin.err" | head -1
CLIENT=$(grep -o 'SHA-256: *[0-9A-F:]*' "$OUT/1-sem-pin.err" | head -1 | awk '{print $2}')
[[ -n $CLIENT && $CLIENT == "$INDEP" ]] && echo "impressão confere com o canal independente" || echo "IMPRESSÃO DIVERGENTE ou ausente"
grep -c '"credential' "$OUT/1-sem-pin.jsonl" | sed 's/^/eventos de credencial antes da recusa: /'

step "fixação e conexão com NLA"
ed cert pin win11 "$INDEP" >/dev/null && echo "fixado"
ed connect win11 --engine "$ENGINE" --password-stdin --json --timeout 60 --frames 20 \
    --screenshot "$OUT/2-sessao.png" < "$VM_DIR/labuser.password" > "$OUT/2-com-pin.jsonl" 2> "$OUT/2-com-pin.err"
echo "saída: $?"
ls -la "$OUT/2-sessao.png" 2>/dev/null | awk '{print "captura:", $5, "bytes"}'
tail -3 "$OUT/2-com-pin.jsonl"

step "senha errada"
echo "senha-errada-de-teste" | ed connect win11 --engine "$ENGINE" --password-stdin --json --timeout 40 \
    > "$OUT/3-senha-errada.jsonl" 2> "$OUT/3-senha-errada.err"
echo "saída: $?"
grep -oE 'ED-[A-Z]+-[0-9]+' "$OUT/3-senha-errada.jsonl" "$OUT/3-senha-errada.err" | sort -u | head -3

step "troca de certificado (fixação diferente da apresentada)"
FAKE=$(python3 -I -c 'import secrets; h=secrets.token_hex(32).upper(); print(":".join(h[i:i+2] for i in range(0,64,2)))')
ed cert pin win11 "$FAKE" > "$OUT/4-pin.out" 2>&1; echo "cert pin com outra impressão: saída $?"
ed connect win11 --engine "$ENGINE" --password-stdin --json --timeout 40 \
    < "$VM_DIR/labuser.password" > "$OUT/4-troca.jsonl" 2> "$OUT/4-troca.err"
echo "saída: $?"
grep -oE 'ED-[A-Z]+-[0-9]+' "$OUT/4-troca.jsonl" "$OUT/4-troca.err" | sort -u | head -3
echo "resultados em $OUT"
