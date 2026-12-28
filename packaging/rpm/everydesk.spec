# Empacotamento Fedora (T-150). Gerar as fontes a partir da raiz do repositório:
#   git archive --prefix=everydesk-%%{version}/ -o everydesk-%%{version}.tar.gz HEAD
#   cargo vendor --locked --sync crates/everydesk-rdpd/Cargo.toml vendor
#   tar czf everydesk-%%{version}-vendor.tar.gz vendor
# O build é offline (mock/koji não têm rede); o vendor garante as versões do Cargo.lock.

%global selinuxtype targeted
%global modulename everydesk

# O perfil release do workspace remove símbolos (strip); sem DWARF não há o que extrair.
%global debug_package %{nil}

%bcond check 1
# App Flutter (acessar e "Este computador"): a CI compila o bundle e ele chega como fonte separada
# (Source10). Sem `--with flutter_bundles` o pacote sai só com o agente, o PAM e o SELinux.
%bcond flutter_bundles 0

%if %{with flutter_bundles}
# Bibliotecas privadas do bundle não viram Provides/Requires do sistema.
%global __provides_exclude_from ^%{_libdir}/everydesk/app/.*$
%global __requires_exclude ^(libflutter_linux_gtk|libapp|libeverydesk_ffi)\\.so.*$
%endif

Name:           everydesk
Version:        1.0.0
Release:        1%{?dist}
Summary:        Acesso remoto RDP: acessar outros computadores e deixar este ser acessado
License:        Apache-2.0
URL:            https://github.com/Jerthon/everydesk
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
%if %{with flutter_bundles}
Source10:       everydesk-app-linux-x64.tar.gz
%endif

ExclusiveArch:  %{rust_arches}

BuildRequires:  cargo >= 1.98
BuildRequires:  rust >= 1.98
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  bzip2
BuildRequires:  selinux-policy-devel
BuildRequires:  systemd-rpm-macros
# Captura do servidor RDP próprio (feature capture): bindgen sobre os cabeçalhos do PipeWire.
BuildRequires:  clang
BuildRequires:  pkgconfig(libpipewire-0.3)
%if %{with check}
# Os testes do keymap do servidor próprio compilam o ABNT2 pela libxkbcommon (T-258).
BuildRequires:  libxkbcommon
BuildRequires:  xkeyboard-config
%endif

Requires:       dbus
# O servidor próprio abre a libxkbcommon em tempo de execução para o texto do teclado virtual (T-258).
Requires:       libxkbcommon
Requires:       polkit
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
# Sem codificação H.264 por hardware (VM, NVIDIA), o KRdp só codifica com o OpenH264 da Cisco; com o
# noopenh264 do Fedora não sai imagem nenhuma (visto em VM). Fraca: repositório da Cisco fora do ar
# ou desligado não pode impedir a instalação.
Recommends:     openh264
# O servidor próprio vem no pacote; KRdp e GRD ficam como alternativa, fracos e só o do desktop instalado
# (condição), para um host KDE não ganhar o GRD nem um GNOME o KRdp.
Recommends:     (krdp if plasma-workspace)
Recommends:     (gnome-remote-desktop if gnome-shell)
%{?selinux_requires}
%{?systemd_requires}
%if %{with flutter_bundles}
# O motor depende do layout de structs da série dos headers do build (freerdp-sys), a 3.34 do Fedora 44;
# outra série em tempo de execução é recusada pelo app, então o pacote prende a série em vez de quebrar
# depois do dnf. O freerdp do Fedora tem Epoch 2: sem ele, "< 3.35" nunca casa e ">= 3.34" aceita
# qualquer versão.
Requires:       (freerdp-libs >= 2:3.34 with freerdp-libs < 2:3.35)
Requires:       gtk3
Requires:       hicolor-icon-theme
%endif
# Pacotes separados da 0.1.0-1, hoje dentro deste.
Obsoletes:      %{name}-agent < %{version}-%{release}
Provides:       %{name}-agent = %{version}-%{release}
Obsoletes:      %{name}-selinux < %{version}-%{release}
Provides:       %{name}-selinux = %{version}-%{release}
Obsoletes:      %{name}-pam < %{version}-%{release}
Provides:       %{name}-pam = %{version}-%{release}
Obsoletes:      %{name}-client < %{version}-%{release}
Provides:       %{name}-client = %{version}-%{release}
Obsoletes:      %{name}-host-ui < %{version}-%{release}
Provides:       %{name}-host-ui = %{version}-%{release}

%description
Um instalador para o computador inteiro. O app EveryDesk acessa outros computadores por RDP (hosts
Linux na sessão existente com a tela física protegida, Windows, RD Gateway, Control Plane e
terminal SSH/SFTP) e, na aba "Este computador", deixa este ser acessado: endpoints, quem pode
entrar e de onde, energia e auditoria.

Inclui o everydesk-agentd (serviço de sistema com usuário dedicado), o agente de sessão, o servidor
RDP próprio (everydesk-rdpd: entra-se com o usuário e a senha da conta, com NLA), o painel de
privacidade, a CLI everydeskctl, o módulo SELinux que confina o agente e o gancho PAM de retomada
presencial, ligado sozinho ao Plasma Login, ao SDDM e à tela de bloqueio do KDE. O agente não abre
portas: endpoints exigem autorização de administrador (polkit).

%package lan
Summary:        API de status do EveryDesk na LAN (opcional)
Requires:       %{name} = %{version}-%{release}
%{?systemd_requires}

%description lan
Serviço opcional e sem privilégio que expõe, só para clientes pareados por mTLS, o estado de
privacidade por endpoint e repassa pedidos de compartilhamento ao painel (T-507).
Vem desligado: exige /etc/everydesk/lan.toml com clientes pareados e `systemctl enable`.

%package cp
Summary:        Control Plane self-hosted do EveryDesk
%{?systemd_requires}

%description cp
Control Plane opcional e self-hosted do EveryDesk (API REST, enrollment e revogação). Requer
PostgreSQL 16+ e o arquivo /etc/everydesk-cp/cp.toml antes de habilitar o serviço.

%prep
%autosetup -n %{name}-%{version} -a 1
mkdir -p .cargo
cat > .cargo/config.toml << 'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

%build
# Chave pública de release embutida nos binários (matriz e atualização); o diretório em /etc soma a ela.
export EVERYDESK_MATRIX_PUBKEY="$(sed -n 2p packaging/config/matrix-keys.d/everydesk-release.pub)"
export EVERYDESK_RELEASE_PUBKEY="$EVERYDESK_MATRIX_PUBKEY"
cargo build --release --locked --offline \
    -p everydesk-agentd \
    -p everydesk-session-agent \
    -p everydesk-ctl \
    -p everydesk-login-notice \
    -p pam-everydesk \
    -p everydesk-lan \
    -p everydesk-cp
# Servidor RDP próprio: workspace separado (SPEC §6.18), com o mesmo vendor.
cargo build --release --locked --offline \
    --manifest-path crates/everydesk-rdpd/Cargo.toml --target-dir target/rdpd
make -C packaging/selinux -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp
bzip2 -9 packaging/selinux/%{modulename}.pp

%install
install -Dpm 0755 target/release/everydesk-agentd %{buildroot}%{_libexecdir}/everydesk/everydesk-agentd
install -Dpm 0755 target/release/everydesk-session-agent %{buildroot}%{_libexecdir}/everydesk/everydesk-session-agent
install -Dpm 0755 target/rdpd/release/everydesk-rdpd %{buildroot}%{_libexecdir}/everydesk/everydesk-rdpd
install -Dpm 0755 target/release/everydeskctl %{buildroot}%{_bindir}/everydeskctl
install -Dpm 0755 target/release/everydesk-login-notice %{buildroot}%{_libexecdir}/everydesk/everydesk-login-notice
install -Dpm 0755 target/release/everydesk-cp %{buildroot}%{_bindir}/everydesk-cp
install -Dpm 0755 target/release/libpam_everydesk.so %{buildroot}%{_libdir}/security/pam_everydesk.so
install -Dpm 0755 packaging/pam/everydesk-pam-setup %{buildroot}%{_libexecdir}/everydesk/everydesk-pam-setup
install -Dpm 0755 target/release/everydesk-lan %{buildroot}%{_libexecdir}/everydesk/everydesk-lan
install -Dpm 0644 packaging/systemd/everydesk-lan.service %{buildroot}%{_unitdir}/everydesk-lan.service
install -Dpm 0644 packaging/systemd/everydesk-lan.sysusers %{buildroot}%{_sysusersdir}/everydesk-lan.conf
install -Dpm 0644 packaging/config/lan.toml.example %{buildroot}%{_datadir}/everydesk/examples/lan.toml.example

install -Dpm 0644 packaging/systemd/everydesk-agentd.service %{buildroot}%{_unitdir}/everydesk-agentd.service
install -Dpm 0644 packaging/systemd/everydesk-cp.service %{buildroot}%{_unitdir}/everydesk-cp.service
install -Dpm 0644 packaging/systemd/everydesk-session-agent.service %{buildroot}%{_userunitdir}/everydesk-session-agent.service
# Sem [Install]: o agente de sessão liga e desliga o servidor conforme os endpoints.
install -Dpm 0644 packaging/systemd/app-org.everydesk.Rdpd.service %{buildroot}%{_userunitdir}/app-org.everydesk.Rdpd.service
install -Dpm 0644 packaging/desktop/org.everydesk.Rdpd.desktop %{buildroot}%{_datadir}/applications/org.everydesk.Rdpd.desktop
install -Dpm 0644 packaging/pam/everydesk-rdp %{buildroot}%{_sysconfdir}/pam.d/everydesk-rdp
install -Dpm 0644 packaging/systemd/everydesk-login-notice.service %{buildroot}%{_userunitdir}/everydesk-login-notice.service
# Só a sessão do greeter do Plasma Login sobe este alvo.
install -d %{buildroot}%{_userunitdir}/plasma-login-wayland.target.wants
ln -s ../everydesk-login-notice.service %{buildroot}%{_userunitdir}/plasma-login-wayland.target.wants/everydesk-login-notice.service
install -Dpm 0644 packaging/dconf/00-everydesk-login-notice %{buildroot}%{_sysconfdir}/dconf/db/gdm.d/00-everydesk-login-notice
install -Dpm 0644 packaging/systemd/everydesk-xrdp.service %{buildroot}%{_unitdir}/everydesk-xrdp.service
install -Dpm 0644 packaging/systemd/everydesk-xrdp-sesman.service %{buildroot}%{_unitdir}/everydesk-xrdp-sesman.service
install -Dpm 0644 packaging/systemd/90-everydesk.preset %{buildroot}%{_presetdir}/90-everydesk.preset
install -Dpm 0644 packaging/systemd/90-everydesk-user.preset %{buildroot}%{_userpresetdir}/90-everydesk.preset
install -Dpm 0644 packaging/systemd/everydesk.sysusers %{buildroot}%{_sysusersdir}/everydesk.conf
install -Dpm 0644 packaging/systemd/everydesk-cp.sysusers %{buildroot}%{_sysusersdir}/everydesk-cp.conf
install -Dpm 0644 packaging/systemd/everydesk.tmpfiles %{buildroot}%{_tmpfilesdir}/everydesk.conf
install -Dpm 0644 packaging/systemd/everydesk-cp.tmpfiles %{buildroot}%{_tmpfilesdir}/everydesk-cp.conf

install -Dpm 0644 packaging/dbus/org.everydesk.Agent1.conf %{buildroot}%{_datadir}/dbus-1/system.d/org.everydesk.Agent1.conf
install -Dpm 0644 packaging/polkit/org.everydesk.policy %{buildroot}%{_datadir}/polkit-1/actions/org.everydesk.policy
install -Dpm 0644 packaging/polkit/50-everydesk.rules %{buildroot}%{_datadir}/polkit-1/rules.d/50-everydesk.rules

install -Dpm 0640 packaging/config/agent.toml %{buildroot}%{_sysconfdir}/everydesk/agent.toml
# Chave pública de release (minisign): verifica a matriz e o canal de atualização. A privada nunca sai
# da máquina de assinatura.
install -Dpm 0644 packaging/config/matrix-keys.d/everydesk-release.pub %{buildroot}%{_sysconfdir}/everydesk/matrix-keys.d/everydesk-release.pub
install -Dpm 0644 packaging/config/matrix-keys.d/everydesk-release.pub %{buildroot}%{_sysconfdir}/everydesk/update-keys.d/everydesk-release.pub
install -Dpm 0644 packaging/config/policy-personal.toml %{buildroot}%{_datadir}/everydesk/examples/policy-personal.toml
install -Dpm 0644 packaging/config/policy-corporate.toml %{buildroot}%{_datadir}/everydesk/examples/policy-corporate.toml
# A assinatura (.minisig) entra quando o pipeline de release a gerar; sem ela o agente falha fechado
# (ED-MTX-001) e nenhum modo P0 é liberado.
install -Dpm 0644 -t %{buildroot}%{_datadir}/everydesk/matrix homologation/matrix/matrix.toml*

install -d -m 0750 %{buildroot}%{_sharedstatedir}/everydesk
install -d -m 0750 %{buildroot}%{_localstatedir}/log/everydesk
install -d -m 0750 %{buildroot}%{_sysconfdir}/everydesk
install -d -m 0750 %{buildroot}%{_sharedstatedir}/everydesk-cp
install -d -m 0750 %{buildroot}%{_sysconfdir}/everydesk-cp

install -Dpm 0644 packaging/selinux/%{modulename}.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
install -Dpm 0644 packaging/selinux/%{modulename}.if %{buildroot}%{_datadir}/selinux/devel/include/distributed/%{modulename}.if

%if %{with flutter_bundles}
# Bundle pronto da CI: executável + lib/ + data/; o runner acha as bibliotecas por $ORIGIN/lib.
install -d %{buildroot}%{_libdir}/everydesk/app
tar -xzf %{SOURCE10} -C %{buildroot}%{_libdir}/everydesk/app --strip-components=1
find %{buildroot}%{_libdir}/everydesk/app -name '*.so' -exec chmod 0755 {} +
install -d %{buildroot}%{_bindir}
ln -s ../%{_lib}/everydesk/app/everydesk %{buildroot}%{_bindir}/everydesk
install -Dpm 0644 packaging/desktop/org.everydesk.EveryDesk.desktop %{buildroot}%{_datadir}/applications/org.everydesk.EveryDesk.desktop
install -Dpm 0644 packaging/icons/org.everydesk.EveryDesk.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/org.everydesk.EveryDesk.png
# O app sobe no login só na bandeja (T-236), no lugar do antigo everydesk-panel.
install -Dpm 0644 packaging/desktop/everydesk-autostart.desktop %{buildroot}%{_sysconfdir}/xdg/autostart/org.everydesk.EveryDesk.desktop
%endif

%if %{with check}
%check
cargo test --release --locked --offline \
    -p everydesk-agentd \
    -p everydesk-session-agent \
    -p everydesk-ctl \
    -p everydesk-login-notice \
    -p pam-everydesk \
    -p everydesk-lan \
    -p everydesk-cp
cargo test --release --locked --offline \
    --manifest-path crates/everydesk-rdpd/Cargo.toml --target-dir target/rdpd
%endif

%pre
%selinux_relabel_pre -s %{selinuxtype}
# Vindo dos pacotes separados da 0.1.0-1: os scriptlets de remoção deles rodam depois desta
# instalação e desabilitam o serviço e tiram o módulo SELinux; o posttrans desfaz os dois.
if [ $1 -eq 1 ] && [ -e %{_libexecdir}/everydesk/everydesk-agentd ]; then
    mkdir -p %{_localstatedir}/lib/rpm-state/everydesk
    touch %{_localstatedir}/lib/rpm-state/everydesk/migrate-split
fi

%post
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%systemd_post everydesk-agentd.service
%systemd_user_post everydesk-session-agent.service
%tmpfiles_create %{_tmpfilesdir}/everydesk.conf
# Banner do GDM lido de /run/everydesk/login-notice.
if [ -x %{_bindir}/dconf ]; then dconf update >/dev/null 2>&1 || :; fi

%preun
# Remoção final (não atualização): fecha endpoints e devolve a configuração dos backends enquanto o
# agente ainda roda, e tira o gancho das pilhas PAM antes de o módulo sumir.
if [ $1 -eq 0 ]; then
    %{_bindir}/everydeskctl deprovision --yes >/dev/null 2>&1 || :
    %{_libexecdir}/everydesk/everydesk-pam-setup remove || :
fi
# Agentes de sessão antes do de sistema: sem ele, ficariam tentando se registrar de novo.
%systemd_user_preun everydesk-session-agent.service
%systemd_preun everydesk-agentd.service

%postun
%systemd_postun_with_restart everydesk-agentd.service
%systemd_user_postun_with_restart everydesk-session-agent.service
if [ $1 -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
    if [ -x %{_bindir}/dconf ]; then dconf update >/dev/null 2>&1 || :; fi
fi

%posttrans
if [ -e %{_localstatedir}/lib/rpm-state/everydesk/migrate-split ]; then
    %selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
    systemctl preset everydesk-agentd.service >/dev/null 2>&1 || :
    systemctl --global preset everydesk-session-agent.service >/dev/null 2>&1 || :
    rm -rf %{_localstatedir}/lib/rpm-state/everydesk
fi
%selinux_relabel_post -s %{selinuxtype}
%{_libexecdir}/everydesk/everydesk-pam-setup install || :
# O preset habilita na instalação; iniciar só aqui, com o módulo SELinux carregado e os rótulos
# aplicados. Serviço desabilitado pelo administrador continua parado.
if [ -d /run/systemd/system ] && systemctl is-enabled --quiet everydesk-agentd.service; then
    systemctl start everydesk-agentd.service || :
fi
# Sessões gráficas já abertas ganham o agente de sessão agora, sem esperar o próximo login: o endpoint
# KRdp depende dele. Desabilitado globalmente pelo administrador, continua parado.
if [ -d /run/systemd/system ] && systemctl --global is-enabled --quiet everydesk-session-agent.service; then
    for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
        if systemctl --user -M "$uid@" is-active --quiet graphical-session.target 2>/dev/null; then
            systemctl --user -M "$uid@" start everydesk-session-agent.service >/dev/null 2>&1 || :
        fi
    done
fi
# A bandeja passou para o app (T-236): o painel antigo, já sem o binário, sai das sessões abertas.
pkill -x everydesk-panel >/dev/null 2>&1 || :

# Da 0.1.0-29 em diante, o servidor próprio troca de versão sozinho quando fica sem conexão (T-235). O de
# antes não sabe fazer isso: na atualização a partir dele, ele reinicia, e a conexão aberta cai. Roda ao
# sair o pacote antigo, com os arquivos novos já no lugar.
%triggerun -- everydesk < 0.1.0-29
if [ -d /run/systemd/system ]; then
    for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
        systemctl --user -M "$uid@" try-restart app-org.everydesk.Rdpd.service >/dev/null 2>&1 || :
    done
fi

# Pilha PAM do fornecedor mudou (ou sumiu): a cópia gerenciada em /etc acompanha.
%transfiletriggerin -- %{_prefix}/lib/pam.d
%{_libexecdir}/everydesk/everydesk-pam-setup install || :

%transfiletriggerpostun -- %{_prefix}/lib/pam.d
%{_libexecdir}/everydesk/everydesk-pam-setup install || :

%post lan
%systemd_post everydesk-lan.service

%preun lan
%systemd_preun everydesk-lan.service

%postun lan
%systemd_postun_with_restart everydesk-lan.service

%post cp
%systemd_post everydesk-cp.service
%tmpfiles_create %{_tmpfilesdir}/everydesk-cp.conf

%preun cp
%systemd_preun everydesk-cp.service

%postun cp
%systemd_postun_with_restart everydesk-cp.service

%files
%license LICENSE NOTICE
%dir %{_libexecdir}/everydesk
%{_libexecdir}/everydesk/everydesk-agentd
%{_libexecdir}/everydesk/everydesk-session-agent
%{_libexecdir}/everydesk/everydesk-rdpd
%{_libexecdir}/everydesk/everydesk-pam-setup
%{_libdir}/security/pam_everydesk.so
%{_bindir}/everydeskctl
%{_unitdir}/everydesk-agentd.service
%{_unitdir}/everydesk-xrdp.service
%{_unitdir}/everydesk-xrdp-sesman.service
%{_userunitdir}/everydesk-session-agent.service
%{_userunitdir}/app-org.everydesk.Rdpd.service
%{_datadir}/applications/org.everydesk.Rdpd.desktop
%config(noreplace) %{_sysconfdir}/pam.d/everydesk-rdp
%{_libexecdir}/everydesk/everydesk-login-notice
%{_userunitdir}/everydesk-login-notice.service
%dir %{_userunitdir}/plasma-login-wayland.target.wants
%{_userunitdir}/plasma-login-wayland.target.wants/everydesk-login-notice.service
%dir %{_sysconfdir}/dconf/db/gdm.d
%config(noreplace) %{_sysconfdir}/dconf/db/gdm.d/00-everydesk-login-notice
%{_presetdir}/90-everydesk.preset
%{_userpresetdir}/90-everydesk.preset
%{_sysusersdir}/everydesk.conf
%{_tmpfilesdir}/everydesk.conf
%{_datadir}/dbus-1/system.d/org.everydesk.Agent1.conf
%{_datadir}/polkit-1/actions/org.everydesk.policy
%{_datadir}/polkit-1/rules.d/50-everydesk.rules
%{_datadir}/everydesk/
%dir %attr(0750,everydesk,everydesk) %{_sharedstatedir}/everydesk
%dir %attr(0750,everydesk,everydesk) %{_localstatedir}/log/everydesk
%dir %attr(0750,root,everydesk) %{_sysconfdir}/everydesk
%config(noreplace) %attr(0640,root,everydesk) %{_sysconfdir}/everydesk/agent.toml
%dir %attr(0755,root,root) %{_sysconfdir}/everydesk/matrix-keys.d
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/everydesk/matrix-keys.d/everydesk-release.pub
%dir %attr(0755,root,root) %{_sysconfdir}/everydesk/update-keys.d
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/everydesk/update-keys.d/everydesk-release.pub
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%{_datadir}/selinux/devel/include/distributed/%{modulename}.if
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/200/%{modulename}
%if %{with flutter_bundles}
%{_bindir}/everydesk
%{_libdir}/everydesk/
%{_datadir}/applications/org.everydesk.EveryDesk.desktop
%{_datadir}/icons/hicolor/256x256/apps/org.everydesk.EveryDesk.png
%config(noreplace) %{_sysconfdir}/xdg/autostart/org.everydesk.EveryDesk.desktop
%endif

%files lan
%license LICENSE NOTICE
%{_libexecdir}/everydesk/everydesk-lan
%{_unitdir}/everydesk-lan.service
%{_sysusersdir}/everydesk-lan.conf
%{_datadir}/everydesk/examples/lan.toml.example

%files cp
%license LICENSE NOTICE
%{_bindir}/everydesk-cp
%{_unitdir}/everydesk-cp.service
%{_sysusersdir}/everydesk-cp.conf
%{_tmpfilesdir}/everydesk-cp.conf
%dir %attr(0750,everydesk-cp,everydesk-cp) %{_sharedstatedir}/everydesk-cp
%dir %attr(0750,root,everydesk-cp) %{_sysconfdir}/everydesk-cp

%changelog
* Sun Dec 27 2026 EveryDesk Packaging <packaging@example.invalid> - 1.0.0-1
- Primeira versão pública, sob a licença MIT.
- Mídia: som, microfone, área de transferência, resolução dinâmica e vários monitores aparecem como
  suportados em todos os backends; sai o aviso de recurso não verificado.
- Segurança: uma mensagem malformada de qualquer usuário local não derruba mais a conexão do agente com o
  D-Bus (RUSTSEC-2026-0724); outras dependências com aviso de segurança também foram atualizadas.

* Sun Dec 27 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-43
- Android: o som do computador acessado sai no celular e o microfone do celular chega ao computador.
  Áudio com foco: cala numa ligação e volta sozinho. O painel da sessão liga o microfone sem precisar
  editar a conexão (T-271).
- Servidor próprio: o microfone de quem acessa fecha quando o último programa para de gravar. Com o
  PipeWire 1.6, ele ficava aberto até o fim da sessão (T-271).
- Senha recusada na reconexão: o app diz que foi a senha, em vez de falha de rede, e não insiste
  (T-270).

* Sun Dec 27 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-42
- O modo escolhido ao conectar vale também quando o perfil só tem um: numa porta com os dois modos, o
  compartilhado abria o privado. Quando o computador recusa a conexão, o app diz o motivo e onde
  conferir, sem insistir (T-266).
- Servidor próprio: o compartilhado logo depois do privado traz a sessão do titular, bloqueada, da tela
  de login para o monitor; antes não havia imagem, e o cliente caía e reconectava sem parar. No KDE, o
  fim de um privado de poucos segundos não deixa mais a sessão aberta (T-267).
- Celular: o teclado e as teclas extras cobrem a imagem em vez de encolhê-la, e a parte à mostra segue o
  ponteiro; para ver menor, use a pinça (T-268).
- Android: a sessão continua no ar com o app fora da tela, com uma notificação para voltar ou
  desconectar; se a rede cair nesse tempo, ela reconecta sozinha na volta. Servidor próprio: sair do app
  no meio de uma troca de tamanho da tela não derruba mais a conexão (T-269).
- O agente de sessão volta a se registrar depois de o agentd ficar minutos fora do ar (T-262).

* Tue Dec 15 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-41
- App na bandeja, no Wayland: a janela reaberta pelo ícone, pelo menu ou abrindo o app de novo volta
  com o conteúdo; ficava preta até mudar de tamanho (T-261).

* Tue Dec 15 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-40
- Servidor próprio no KDE: o texto do teclado do celular vai pelas teclas do layout da sessão,
  com Shift, AltGr e teclas mortas de verdade. Com um método de entrada no KWin, como o IBus, o "@"
  saía "2", a "/" e a "?" saíam "q" e "w", e a letra seguinte saía maiúscula (T-258).

* Mon Dec 14 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-39
- Celular: o Enter do teclado do aparelho chega ao host como a tecla Enter; nos teclados que o
  mandam como tecla, e não como texto, ele não fazia nada (T-256).
- Novo endpoint: o identificador e a porta vêm livres, as regras valem enquanto se digita, e a
  recusa do agente aparece no diálogo, com o que foi preenchido (T-257). A ajuda de Endpoints diz
  que o endpoint do servidor próprio pode oferecer mais de um modo.

* Mon Dec 14 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-38
- Servidor próprio: um endpoint pode oferecer o modo privado e o compartilhado. O app pergunta o modo
  ao conectar e o pede ao servidor, e o mstsc fica com o privado. Atualize o Control Plane antes dos
  hosts: o anterior recusa o endpoint de dois modos (T-255).
- Terminal SSH no celular: com a sessão aberta, o voltar à tela inicial fica na barra, e o menu dos
  perfis abre pela direita (T-254).

* Mon Dec 14 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-37
- RD Gateway pelo RPC-over-HTTP no motor IronRDP (o do app do celular e o do DEB): o envio ao Windows
  não espera mais a resposta do gateway, e o que chega só se acumula até a janela de recepção, agora de
  256 KiB; antes a imagem ficava pesada e a sessão caía ao arrastar uma janela (T-252).
- Terminal SSH no celular e em janela estreita: a lista de perfis ocupa a tela até haver sessão e, com
  ela, vira menu lateral; no celular, a tela inicial tem "Últimos acessos" e "Computadores salvos" em
  abas (T-253).

* Sun Dec 13 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-36
- Servidor próprio: o ponteiro de 32 bits vai com a máscara AND e, acima de 32×32, só ao cliente que
  anuncia o ponteiro grande (os outros o recebem reduzido), para o mstsc mostrar a forma do cursor
  (T-251).
- ED-GW-002 com orientação: a CAP do gateway libera contas; a RAP, computadores e portas (T-250).

* Sun Dec 13 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-35
- RD Gateway no motor IronRDP (o do app do celular e o do DEB): quando o gateway derruba o transporte
  HTTP sem responder, ou responde 404, a conexão segue pelo RPC-over-HTTP, como no mstsc e no FreeRDP,
  com o mesmo certificado aprovado e sem aceitar termo em nome da pessoa (T-250).

* Sun Dec 13 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-34
- RD Gateway no motor IronRDP (o do app do celular e o do DEB): túnel MS-TSGU por WebSocket ou HTTP,
  com o certificado do gateway decidido antes de qualquer senha (T-247).
- App do celular: a tela do computador acessado nasce do tamanho do aparelho e o acompanha ao girar ou
  abrir um dobrável (T-248), e a barra da sessão ocupa só os botões e fica, aberta ou recolhida, onde a
  pessoa a deixar (T-249).
- Motor IronRDP no Android: com a rede caída e dado pendente, a conexão cai em cerca de 10 s e a
  reconexão começa.

* Sun Dec 13 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-33
- Servidor próprio no modo compartilhado com dois monitores ou mais: manda a quem acessa o arranjo dos
  monitores físicos (Monitor Layout PDU), e o app do celular escolhe e alterna a tela (T-246).
- Com o motor IronRDP, o everydesk-cli diz quantos monitores o computador acessado tem.

* Sun Dec 13 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-32
- "Novo endpoint" com o servidor próprio já pede a senha da conta, confirmada logo depois da criação;
  recusada ou em branco, o diálogo "Endpoint criado" a pede ali mesmo, sem ir ao Status (T-245).
- Correções da varredura de código de 12 e 13/12 (erros de lógica, falhas de segurança e desempenho)
  no servidor próprio, no agente, no Control Plane, no cliente e no app (T-244).

* Sat Dec 12 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-31
- Servidor próprio, vários monitores: no modo privado, cada monitor de quem acessa vira um monitor do
  computador, na mesma posição, também quando o mstsc ou o FreeRDP os mandam na conexão; no
  compartilhado, quem acessa vê todos os monitores, e não só o primeiro (T-190).
- Câmera de quem acessa: o app manda a câmera escolhida no perfil (desligada por padrão), e o servidor
  próprio a recebe e dá à sessão uma câmera do PipeWire, que só liga enquanto algum programa a usa. A
  tela Mídia libera ou bloqueia a câmera por conta (T-243).
- O editor de perfil não mostra mais "Usar todos os monitores", que ainda não tinha efeito no app (T-110).

* Fri Dec 11 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-30
- Um app só: o EveryDesk fica na bandeja no lugar do painel "EveryDesk — Privacidade" (everydesk-panel,
  que sai do pacote). Ele sobe no login sem janela, fechar a janela o leva para a bandeja, e o menu do
  ícone tem "Encerrar", que fecha o app e para o serviço. Na atualização, o painel em execução é
  encerrado (T-236).
- Este computador: serviço com iniciar, parar e reiniciar no Status, com a versão e a matriz; auditoria em
  Registros; contas e grupos em Autorizações e dispositivo em Sessões, com a tela Pessoas desfeita; o
  estado das sessões em selo traduzido; a tela Atualizações saiu (T-237, T-238, T-240).
- Energia com controles de suspensão, tampa e Wake-on-LAN, também pelo everydeskctl power (T-239).
- Mídia: cada conta liga ou desliga o som e o microfone do servidor próprio, sem passar da política (T-242).
- Idiomas: espanhol, além de português e inglês; o app abre no idioma do sistema (T-241).
- Servidor próprio: passa à versão nova depois de uma atualização do pacote, sem conexão no ar (T-235);
  redimensionar o mstsc no modo privado sem H.264 não deixa mais a tela preta (T-232).
- App: ao ser reaberto, mostra a configuração do acesso não assistido gravada no agente (T-234).
- everydeskctl diagnose mostra as notas do firewall, como a zona 'public' do firewalld (T-230).

* Thu Dec 10 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-23
- Agente: a porta de um endpoint do servidor próprio com outro programa, como a Área de trabalho remota
  do KDE ligada na 3389, aparece no diagnóstico como endpoint fora do ar, com ED-PORT-001 e o nome do
  programa. Antes, o endpoint aparecia como escutando.

* Wed Dec 09 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-22
- Servidor próprio: no modo privado, o mouse e o teclado seguem depois de a janela do cliente crescer.
  O portal recusa a posição do ponteiro além do tamanho do monitor no começo da sessão; além dele, o
  ponteiro anda pela diferença, e a recusa de um evento não encerra mais a entrada.

* Wed Dec 09 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-21
- Servidor próprio: com o canal gráfico pronto, a tela não sai mais pelo caminho clássico, nem à espera
  do primeiro quadro H.264. O mstsc do Windows 11 que recebia esse quadro clássico no modo privado
  ficava com a tela preta, mesmo recebendo o vídeo.

* Wed Dec 09 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-20
- Servidor próprio: a superfície e o quadro H.264 vão no múltiplo de 16 (antes, só par). Com a tela fora
  dele, como a janela padrão do mstsc numa VM, o mstsc do Windows 11 derrubava a conexão logo depois do
  login (erro 0x1108) ou ficava com a tela preta.

* Tue Dec 08 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-19
- App: o cursor sobre a tela remota segue o do host (seta de redimensionar, cursor de texto, mão nos
  links) e some quando o host o esconde, com o FreeRDP e com o IronRDP. Fora da tela remota, na sessão só
  de visualização e durante a reconexão, fica a seta comum.
- Servidor próprio: o cursor escondido chega ao cliente como ponteiro transparente, porque o
  ironrdp-server descarta a atualização de ponteiro sem imagem.
- App: motor FreeRDP na série 3.34. O Fedora 44 trocou a 3.33.1 pela 3.34.1 nas atualizações, e o pacote
  anterior, preso à 3.33, não instala mais numa máquina sem ela.

* Tue Dec 08 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-18
- Control Plane: o token de cadastro vale para um só dispositivo e não expira, salvo prazo definido pelo
  administrador (1 a 8760 h), e leva um nome que acompanha o dispositivo no console.
- Agente: cadastro pelo arquivo /var/lib/everydesk/enroll.toml (url e token, dono root ou everydesk, modo
  0600), lido ao subir e a cada 15 s até cadastrar e apagado depois do cadastro ou da recusa do Control
  Plane.
- App: a resolução da sessão segue a janela. A qualidade adaptativa reduzia a resolução quando a latência
  subia, e a tela ficava esticada e trocando de tamanho sozinha; no perfil "Economia de dados", a redução
  para 75% vale também ao redimensionar.

* Mon Dec 07 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-17
- Correções da auditoria de segurança de 05-07/12/2026. Atualize o Control Plane antes dos agentes: a
  política passa a vir com uma assinatura que cobre também o id da política, o dispositivo e o pedido,
  e um agente desta versão ligado a um CP anterior mantém a política vigente.
- App: o download pelo SFTP recusa nomes do servidor que não sejam um único nome de arquivo; o perfil do
  Control Plane fica ligado ao par dispositivo/endpoint, não ao nome anunciado pelo host; salvar o perfil
  SSH mantém a chave fixada; a pasta de troca falha fechada quando passa do teto de entradas.
- Agente: o endpoint compartilhado passa pela política do acesso não assistido; a autenticação inferida
  no KRdp recusa quando há mais de um candidato; o endpoint é resolvido pela conta que autenticou;
  encerrar uma conexão não derruba as de outros titulares; o aviso na tela de login sai quando a sessão é
  descartada; atualizar ou voltar a matriz pelo D-Bus vale na hora; a selagem do hash NT sai do worker
  assíncrono; o espaçamento do NtlmVerify é por conta; a revogação só é confirmada ao CP quando a queda
  da conexão é vista.
- Servidor próprio: teto de PDUs guardados entre o CredSSP e o veredito do PAM.

* Fri Dec 04 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-16
- Servidor próprio: modo privado também com o GDM, na sessão do KDE Plasma. A tela física vai para a
  tela de login do GDM como no "Trocar usuário": ativa a que já está aberta no seat0 ou pede uma nova.
  Fora da sessão do KDE, a conexão privada é recusada sem tocar na tela física.
- Gancho pam_everydesk também no gdm-password: a retomada pela tela de login do GDM encerra o acesso
  remoto antes de devolver a sessão, e o login no GDM confirma a senha da conta para o NLA.

* Fri Dec 04 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-15
- Servidor próprio: com a senha da conta ainda não confirmada no computador acessado, o NLA responde
  que a conta não está liberada para o acesso remoto (STATUS_LOGON_TYPE_NOT_GRANTED), em vez de
  derrubar a conexão. O app mostra ED-AUTH-003, com a orientação de confirmar a senha da conta, e o
  mstsc mostra a mensagem do Windows para conta sem direito de logon remoto.
- App: o servidor próprio aparece como "EveryDesk <versão>", como os outros backends.

* Fri Dec 04 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-14
- Tudo o que está implementado fica disponível, em laboratório ou produção e em qualquer perfil de
  política: os modos saem da detecção de cada backend, e a matriz assinada, agora de compatibilidade,
  só fecha o que o laboratório reprovou. O modo privado do servidor próprio e do KRdp 6.8 exige Plasma
  Login ou SDDM, que trocam a tela física para o greeter. O modo laboratório saiu: lab_mode no
  agent.toml e lab_mode_allowed na política são ignorados. Atualize o Control Plane antes dos hosts: o
  CP anterior recusa o relatório do agente novo.
- Servidor próprio: taxa de bits do H.264 adaptada à rede.
- Hash NT e keytab selados de novo pelo systemd-creds quando o TPM entra em uso depois da instalação.
- App: no perfil corporativo o editor e a importação de perfil não gravam fixação manual de certificado.
- App: a preferência de medições mostra as medições sobre a tela remota.
- App: área de transferência de texto com o motor FreeRDP, nas direções do perfil e da política, sem
  eco e com teto de 4 MB; o conteúdo não vai para log.
- App: transferência de arquivos pela pasta de troca, com ajuste em Configurações, envio pelo painel
  da sessão, aviso do que chega do host e registro no histórico (direção, tamanho e SHA-256).
- Control Plane: o fim do acesso concedido e a inatividade da política do host chegam ao app, que avisa
  antes e encerra a sessão.

* Fri Dec 04 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-13
- Servidor próprio: H.264 (openh264 da Cisco, com RemoteFX sem ele), som da sessão e microfone do
  cliente, área de transferência de texto e, no modo privado, tela que acompanha a janela do cliente.
- Servidor próprio: o mstsc entra pelo Negotiate (SPNEGO), e conta de domínio entra com Kerberos, com a
  chave do TERMSRV na keytab guardada pelo agente; a resposta NTLM é conferida pelo agente, e o hash
  NT não sai dele (selado pelo systemd-creds onde houver).
- Servidor próprio: privado e compartilhado da mesma conta funcionam juntos, cada um na sua porta.
- Servidor próprio: a TLS e o CredSSP rodam num processo por conexão, trancado por Landlock e seccomp,
  que não tem a chave do certificado, o hash nem a keytab.
- Servidor próprio no GNOME: a liberação do portal é pedida uma vez na console e guardada; as conexões
  seguintes entram sem diálogo.
- A recusa da senha pelo PAM chega ao cliente como recusa, não como falha de rede.
- Servidor próprio, revisão de segurança das conexões: lixo antes da senha não enche a memória, uma
  origem não toma as vagas, as senhas se conferem uma por vez com espera crescente, os sinais do
  agente têm o remetente conferido e a frente de rede ficou mais trancada. Quem não passa da senha não
  chega ao agente nem ao codificador, e cada origem tem um teto de conexões por minuto. Desempenho: TCP
  sem Nagle e com keepalive, entrada agrupada sem perder a soltura das teclas, escrita fora da trava e
  H.264 parado com o mstsc minimizado.
- Login: a fila cheia do agente não segura mais o login pelo PAM.

* Thu Dec 03 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-12
- Aviso de acesso remoto na tela de login do Plasma Login: a faixa não achava o compositor no greeter,
  que não exporta WAYLAND_DISPLAY, e reiniciava sem parar; agora usa o wayland-0, como o Plasma Login.

* Thu Dec 03 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-11
- Servidor RDP próprio (everydesk-rdpd) no pacote: o host é acessado sem KRdp, GRD nem xrdp. No mstsc
  ou no app entra-se com o usuário e a senha da conta, com NLA (hash NT entregue pelo agente) e
  conferência da senha pelo PAM (serviço everydesk-rdp) antes de qualquer quadro.
- Modo privado do servidor próprio: com a conexão autorizada, a tela física vai para a tela de login
  (Plasma Login ou SDDM), o remoto vê a sessão num monitor virtual e entra direto, sem segunda senha.

* Wed Dec 02 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-10
- Control Plane e app: endpoint com "Entrar com a senha da conta" (KRdp só com TLS) passa a conectar
  pelo Control Plane; o perfil recebe a opção do host em vez de tentar NLA (ED-PROTO-002).

* Wed Dec 02 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-9
- Agente: o heartbeat anuncia ao Control Plane a impressão do certificado de cada endpoint (no KRdp,
  a devolvida pelo agente de sessão); sem ela o cliente corporativo recusava com ED-CLI-003.

* Wed Dec 02 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-8
- Agente: trocar a política do host no Control Plane passa a valer mesmo quando a nova tem o mesmo
  número de versão; a política padrão de versão menor deixa de ser recusada como rollback.
- Agente: política nova reavalia na hora os modos (laboratório incluído), sem esperar o ciclo.
- everydeskctl cp-status mostra o id e a versão da política do Control Plane em vigor.

* Tue Dec 01 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-7
- App: Configurações do Control Plane mostra Entrar ou Sair conforme o login, e Sair também encerra a
  sessão no provedor de identidade (revogação do refresh token).
- App: o login mostra o endereço sem o código embutido; o navegador pede o código exibido no app.
- App: computador liberado sem endpoint ativo aparece com aviso, em vez de deixar a lista em branco.
- agent.toml documenta cp_announce_address (endereço entregue aos clientes pelo Control Plane).

* Mon Nov 30 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-6
- Cliente: imagem no acesso compartilhado com KRdp quando a tela do host tem largura ou altura ímpar
  (o FreeRDP descartava todo quadro H.264); a região AVC é cortada na última coluna/linha par.
- ED-PROTO-002 cita a opção "Entrar com a senha da conta do computador" e a tela do erro oferece o botão
  que marca a opção e reconecta.

* Mon Nov 30 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-5
- Endpoint KRdp com opção de entrar com a senha da conta (SystemUserEnabled; desliga o NLA do servidor) e
  perfil do app com a opção correspondente, que aceita TLS só nesse caso.
- Aviso de acesso remoto na tela de login: banner no GDM (dconf, lido de /run/everydesk/login-notice) e
  faixa sobre o greeter do Plasma Login (everydesk-login-notice).

* Mon Nov 30 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-4
- SELinux: a sonda consulta os atributos do binário do GRD (getattr em gnome_remote_desktop_exec_t);
  antes cada início do agente num host com GRD gerava AVC.
- A sonda de desktop só entra nas pastas de processo de /proc: /proc/irq e /proc/pressure geravam AVC
  em hosts com GDM.
- Cliente: com o KRdp, redimensionar a janela reconecta no tamanho novo (o KRdp só escalava o vídeo
  e a imagem borrava); reconexões mantêm o tamanho da janela.
- Aba Acessar: estado no cartão da conexão, uma conexão por perfil e "Abrir" para voltar à sessão.
- Painel de privacidade com o ícone do EveryDesk, opção Sair e uma instância só.
- Ligar o acesso não assistido inclui o próprio usuário entre os titulares.

* Sun Nov 29 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-3
- Endpoint KRdp grava a pré-autorização do portal de acesso remoto (como o painel do KDE faz):
  sem ela a imagem não saía no modo exclusivo, com o pedido de confirmação escondido atrás do greeter.
- Firewall: bloqueio da porta para quem não está nas origens permitidas, com prioridade sobre a zona
  (a FedoraWorkstation abre 1025-65535 para todos).
- Conexão negada devolve a tela física à sessão que estava nela.
- Recomenda o openh264: sem codificação por hardware, o KRdp não gera imagem com o noopenh264.

* Fri Nov 27 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-2
- Um pacote só para o computador: app com os dois lados (acessar e "Este computador"), agente,
  módulo SELinux e gancho PAM ligado sozinho às pilhas do greeter e da tela de bloqueio.
- O agente sobe na instalação.

* Sun Nov 22 2026 EveryDesk Packaging <packaging@example.invalid> - 0.1.0-1
- Primeira versão do empacotamento: agente, módulo SELinux e Control Plane.
