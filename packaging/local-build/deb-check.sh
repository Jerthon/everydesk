#!/usr/bin/env bash
# Validação dos DEBs num Ubuntu 24.04 limpo, com systemd instalado como num KDE Neon real: instalação
# resolvendo dependências, usuários do sysusers, diretórios do tmpfiles, bibliotecas, perfil AppArmor,
# gancho PAM nas pilhas do SDDM e da tela de bloqueio, app aberto num X virtual (com captura de tela) e
# remoção completa (purge), que devolve as pilhas PAM como estavam.
# Uso: deb-check.sh [diretório com os .deb]      (padrão: dist/<versão>/ubuntu-24.04)
source "$(dirname "$0")/common.sh"

DEBS=$(cd "${1:-$DIST/ubuntu-24.04}" && pwd)
compgen -G "$DEBS/*.deb" >/dev/null || die "nenhum .deb em $DEBS"
CHECK=$WORK/deb-check
rm -rf "$CHECK"
mkdir -p "$CHECK"

cat > "$CHECK/check-in-container.sh" <<'EOF'
set -uo pipefail
fail=0
bad() { echo "FALHA: $*"; fail=1; }
apt-get update -qq
apt-get install -y -qq --no-install-recommends systemd apparmor lintian xvfb xauth x11-apps netpbm \
    libgl1-mesa-dri dbus-x11 file pamtester >/dev/null || exit 1
# Pilhas do SDDM e da tela de bloqueio como num Neon, e a do GDM como num Kubuntu com GDM (sem instalar
# os display managers no contêiner).
printf '#%%PAM-1.0\n@include common-auth\n@include common-account\n' > /etc/pam.d/sddm
printf '#%%PAM-1.0\n@include common-auth\n' > /etc/pam.d/kde
printf '#%%PAM-1.0\n@include common-auth\n@include common-account\n' > /etc/pam.d/gdm-password
sha256sum /etc/pam.d/sddm /etc/pam.d/kde /etc/pam.d/gdm-password > /tmp/pam-before.sha256

echo "== lintian (informativo)"
lintian --no-tag-display-limit /debs/*.deb 2>/dev/null | sort | uniq -c | sort -rn | head -40

echo "== instalação"
apt-get install -y -qq /debs/*.deb > /tmp/install.log 2>&1 || { tail -40 /tmp/install.log; exit 1; }
dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version}\n' 'everydesk*' | awk '$1 == "ii"'

echo "== usuários (sysusers)"
getent passwd everydesk everydesk-lan || bad "usuário de sistema ausente"

echo "== diretórios (tmpfiles) e configuração"
stat -c '%U:%G %a %n' /var/lib/everydesk /var/log/everydesk /etc/everydesk /etc/everydesk/agent.toml \
    /etc/everydesk/matrix-keys.d/everydesk-release.pub || bad "diretório ou arquivo ausente"
[ "$(stat -c %U:%G /var/lib/everydesk)" = everydesk:everydesk ] || bad "dono de /var/lib/everydesk"

echo "== binários"
everydeskctl --version || bad everydeskctl
everydeskctl --help | head -4
/usr/libexec/everydesk/everydesk-lan --help | head -4 || bad everydesk-lan
# Sem barramento de sistema no contêiner o agente para logo depois de ler a configuração: o que se
# confere é que ele executa, como o usuário do serviço, e lê o agent.toml.
setpriv --reuid=everydesk --regid=everydesk --init-groups \
    timeout 5 /usr/libexec/everydesk/everydesk-agentd /etc/everydesk/agent.toml 2>&1 | tail -2
# O módulo nunca altera o resultado: numa pilha de teste ele precisa carregar e devolver PAM_IGNORE.
if [ -f /usr/lib/x86_64-linux-gnu/security/pam_everydesk.so ]; then
    printf 'auth optional pam_everydesk.so\nauth required pam_permit.so\naccount required pam_permit.so\n' \
        > /etc/pam.d/everydesk-check
    pamtester everydesk-check root authenticate || bad "pilha PAM com pam_everydesk"
    rm -f /etc/pam.d/everydesk-check
else
    bad "pam_everydesk.so fora de /usr/lib/x86_64-linux-gnu/security"
fi

echo "== gancho PAM nas pilhas do greeter e da tela de bloqueio"
for f in /etc/pam.d/sddm /etc/pam.d/kde /etc/pam.d/gdm-password; do
    [ "$(grep -c '^-\(auth\|account\) optional pam_everydesk\.so$' "$f")" = 2 ] || bad "gancho ausente em $f"
done
# No passwd entra só a fase password (hash NT da senha nova), sem retomada.
[ "$(grep -c 'pam_everydesk\.so' /etc/pam.d/passwd)" = 1 ] \
    && grep -q '^-password optional pam_everydesk\.so$' /etc/pam.d/passwd \
    || bad "fase password ausente em /etc/pam.d/passwd"
grep -l pam_everydesk /etc/pam.d/common-* /etc/pam.d/sudo 2>/dev/null && bad "gancho fora do greeter"
/usr/libexec/everydesk/everydesk-pam-setup install
[ "$(grep -c 'pam_everydesk\.so' /etc/pam.d/sddm)" = 2 ] || bad "reinstalação duplicou o gancho"
[ "$(grep -c 'pam_everydesk\.so' /etc/pam.d/passwd)" = 1 ] || bad "reinstalação duplicou a fase password"
printf '#%%PAM-1.0\n-auth optional pam_everydesk.so\nauth required pam_permit.so\n-account optional pam_everydesk.so\naccount required pam_permit.so\n' \
    > /etc/pam.d/everydesk-check2
pamtester everydesk-check2 root authenticate acct_mgmt || bad "pilha com as linhas do instalador"
rm -f /etc/pam.d/everydesk-check2

echo "== bibliotecas (ldd)"
missing=0
for pkg in $(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'everydesk*' | awk '$1 == "ii" {print $2}'); do
    for f in $(dpkg -L "$pkg"); do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        file -b "$f" | grep -q '^ELF' || continue
        if ldd "$f" 2>&1 | grep 'not found' >/dev/null; then
            echo "$f:"; ldd "$f" | grep 'not found'; missing=1
        fi
    done
done
[ $missing = 0 ] && echo "nenhuma biblioteca faltando" || bad "bibliotecas faltando"
echo "dependências calculadas:"
dpkg-query -W -f '  ${Package}: ${Depends}\n' everydesk

echo "== H.264 do servidor próprio (Recommends)"
# Sem a .so.7 o servidor próprio manda a tela em RemoteFX no Ubuntu 24.04 (T-233).
# Sem o `-q`: ele fecha o cano no primeiro achado, e com o `pipefail` o fim do ldconfig contaria como falha.
dpkg-query -W libopenh264-7 && ldconfig -p | grep 'libopenh264\.so\.7 ' >/dev/null \
    || bad "libopenh264.so.7 ausente: o Recommends não entrou"

echo "== AppArmor (análise, sem carregar no kernel)"
apparmor_parser -Q -T -K /etc/apparmor.d/usr.libexec.everydesk.everydesk-agentd && echo "perfil válido" \
    || bad "perfil AppArmor"
# O contêiner não aplica o perfil; a flag é o que o Neon real cobrou (T-229).
grep -q '^profile everydesk-agentd .*flags=(attach_disconnected)' /etc/apparmor.d/usr.libexec.everydesk.everydesk-agentd \
    && echo "perfil com attach_disconnected" || bad "perfil AppArmor sem attach_disconnected"

echo "== units systemd"
systemd-analyze verify /usr/lib/systemd/system/everydesk-agentd.service \
    /usr/lib/systemd/system/everydesk-lan.service /usr/lib/systemd/user/everydesk-session-agent.service \
    /usr/lib/systemd/user/app-org.everydesk.Rdpd.service \
    2>&1 | grep -v 'Failed to connect\|is not a directory\|^$' | head -10
systemctl is-enabled everydesk-agentd.service everydesk-lan.service 2>&1 | paste -sd' '

echo "== app num X virtual (barramento de sessão próprio)"
for app in everydesk; do
    dbus-run-session -- xvfb-run -a -s '-screen 0 1280x800x24' sh -c "
        $app > /tmp/$app.log 2>&1 & pid=\$!
        sleep 15
        if kill -0 \$pid 2>/dev/null; then
            xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > /out/$app.png
            echo '$app: abriu e seguia rodando após 15 s'
            kill \$pid
        else
            wait \$pid; echo '$app: saiu com código' \$?; exit 1
        fi" || { bad "$app não abriu"; tail -20 "/tmp/$app.log"; }
done

echo "== app na bandeja no lugar do everydesk-panel (T-236)"
grep -qx 'Exec=/usr/bin/everydesk --background' /etc/xdg/autostart/org.everydesk.EveryDesk.desktop \
    && echo "autostart do app" || bad "autostart do app"
for p in /usr/bin/everydesk-panel /etc/xdg/autostart/everydesk-panel.desktop; do
    [ -e "$p" ] && bad "sobrou $p"
done
# Sem StatusNotifierWatcher no X virtual: o app aberto pelo login desiste da bandeja e sai sozinho.
dbus-run-session -- xvfb-run -a -s '-screen 0 1280x800x24' timeout 90 everydesk --background > /tmp/bg.log 2>&1
rc=$?
[ $rc = 0 ] && echo "--background sem bandeja saiu sozinho" || { bad "--background sem bandeja (código $rc)"; tail -10 /tmp/bg.log; }

echo "== remoção completa (purge)"
apt-get purge -y -qq everydesk-lan everydesk > /tmp/purge.log 2>&1 || { tail -20 /tmp/purge.log; bad purge; }
sha256sum -c --quiet /tmp/pam-before.sha256 || bad "pilhas PAM diferentes do original após o purge"
for p in /etc/everydesk /var/lib/everydesk /var/log/everydesk /usr/libexec/everydesk /usr/lib/everydesk \
         /usr/bin/everydeskctl /usr/bin/everydesk /etc/apparmor.d/usr.libexec.everydesk.everydesk-agentd; do
    [ -e "$p" ] && bad "sobrou $p"
done
echo "usuários de sistema ficam após o purge (política Debian): $(getent passwd everydesk everydesk-lan | cut -d: -f1 | paste -sd' ')"
[ $fail = 0 ] && echo "RESULTADO: OK" || echo "RESULTADO: FALHOU"
exit $fail
EOF

podman run --rm --pull=missing --security-opt label=disable -e DEBIAN_FRONTEND=noninteractive \
    -v "$DEBS:/debs:ro" -v "$CHECK:/out" docker.io/library/ubuntu:24.04 bash /out/check-in-container.sh \
    | tee "$CHECK/resultado.txt"
echo "relatório e capturas em $CHECK"
