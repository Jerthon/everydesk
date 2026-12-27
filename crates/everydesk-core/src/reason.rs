use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! reason_codes {
    ($( $variant:ident = $code:literal, $message:literal, $remediation:literal; )+) => {
        /// Catálogo de códigos `ED-*`. O código é estável; o texto pode evoluir.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ReasonCode {
            $( $variant, )+
        }

        impl ReasonCode {
            pub const ALL: &'static [ReasonCode] = &[$( ReasonCode::$variant ),+];

            pub const fn code(self) -> &'static str {
                match self {
                    $( ReasonCode::$variant => $code, )+
                }
            }

            pub const fn message(self) -> &'static str {
                match self {
                    $( ReasonCode::$variant => $message, )+
                }
            }

            pub const fn remediation(self) -> Option<&'static str> {
                let text = match self {
                    $( ReasonCode::$variant => $remediation, )+
                };
                if text.is_empty() { None } else { Some(text) }
            }

            pub fn from_code(code: &str) -> Option<Self> {
                match code {
                    $( $code => Some(ReasonCode::$variant), )+
                    _ => None,
                }
            }
        }
    };
}

reason_codes! {
    PrivModeUnavailable = "ED-PRIV-001", "O modo privado não está disponível neste host: o backend não tira a sessão da tela física.", "Use o servidor próprio na sessão do KDE Plasma (com Plasma Login, SDDM ou GDM) ou o KRdp 6.8+ com Plasma Login ou SDDM; o diagnóstico mostra o motivo.";
    PrivCurtainFailed = "ED-PRIV-002", "A verificação de cortina da console física falhou.", "A sessão foi bloqueada por segurança; consulte o log do backend.";
    PrivPhysicalOutputActive = "ED-PRIV-003", "Uma saída física voltou a exibir a sessão protegida.", "Fail-closed aplicado; reporte a combinação detectada.";
    PrivPhysicalAudioActive = "ED-PRIV-004", "Há áudio ativo em alto-falantes físicos durante a sessão privada.", "Fail-closed aplicado; verifique o roteamento de áudio da sessão.";
    PrivShareUnsupported = "ED-PRIV-005", "O backend não suporta compartilhamento com a tela física nesta versão.", "";
    PrivKnownIncompatible = "ED-PRIV-006", "A matriz de compatibilidade registra que este modo ou recurso não funciona nesta combinação.", "O diagnóstico mostra a entrada da matriz; use outro backend ou endpoint.";
    PrivHandoffTimeout = "ED-PRIV-007", "O handoff não foi confirmado dentro do tempo limite.", "Fail-closed aplicado; tente conectar novamente.";
    PrivHostCaptureActive = "ED-PRIV-008", "Microfone ou câmera físicos do host foram abertos pelo produto.", "Fail-closed aplicado.";
    PrivLockLayerMissing = "ED-PRIV-009", "A sessão deveria estar bloqueada e não está.", "Fail-closed aplicado.";
    PrivVirtualOutputMismatch = "ED-PRIV-010", "A saída virtual está inativa ou vinculada a outra sessão.", "";
    PrivKnownPartial = "ED-PRIV-011", "A matriz de compatibilidade registra funcionamento parcial nesta combinação; não habilita o modo privado.", "";
    PrivShareInvalidState = "ED-PRIV-012", "O compartilhamento só pode partir de uma sessão privada ativa.", "";
    PrivStateUnknown = "ED-PRIV-013", "Estado anterior desconhecido após reinício do agente.", "Fail-closed aplicado até nova verificação.";
    PrivObservationStale = "ED-PRIV-014", "Uma verificação de privacidade ficou sem dados por tempo demais.", "Verifique se o agente de sessão está em execução.";
    SessNoUserSession = "ED-SESS-001", "Nenhuma sessão gráfica do usuário no seat0.", "Faça login presencial ou use um endpoint REMOTE_LOGIN explícito, se provisionado.";
    SessMultipleSessions = "ED-SESS-002", "Há mais de uma sessão gráfica candidata para o usuário.", "Encerre as sessões duplicadas.";
    SessIdentityMismatch = "ED-SESS-003", "A identidade autenticada não corresponde ao titular da sessão.", "";
    SessRemoteAlreadyActive = "ED-SESS-004", "Já existe uma conexão remota ativa para esta sessão.", "Encerre a conexão anterior.";
    SessTakeoverDenied = "ED-SESS-005", "A política não permite assumir uma sessão local desbloqueada.", "Bloqueie a sessão antes de sair.";
    SessReclaimInProgress = "ED-SESS-006", "A retomada presencial está em andamento.", "";
    PolDenied = "ED-POL-001", "Acesso negado pela política (titular, rede de origem ou janela de horário).", "Revise a configuração de acesso não assistido.";
    // ED-POL-002 e ED-POL-003 vêm só de agentes e Control Planes de antes da T-139, que tirou o modo
    // laboratório; ficam no catálogo para ler os relatórios e as auditorias deles.
    PolLabModeForbidden = "ED-POL-002", "O modo laboratório é proibido por esta política.", "";
    PolLabModeActive = "ED-POL-003", "Modo laboratório ativo: combinações não homologadas liberadas para teste.", "Nunca use em produção.";
    PolUnattendedDisabled = "ED-POL-004", "O acesso não assistido não está habilitado neste host.", "Habilite com `everydeskctl unattended enable`.";
    PolInvalid = "ED-POL-005", "Documento de política inválido.", "";
    PortInUse = "ED-PORT-001", "A porta já está em uso por outro serviço.", "Escolha outra porta ou outro IP.";
    PortPubliclyExposed = "ED-PORT-002", "A porta RDP está exposta em interface ou zona pública.", "Ajuste a zona do firewall ou use VPN.";
    PortEndpointConflict = "ED-PORT-003", "Já existe um endpoint neste IP e porta.", "";
    PortZoneWideOpen = "ED-PORT-004", "A porta está aberta para toda a zona do firewall; a restrição de origem não tem efeito.", "Remova a porta ou o serviço rdp da zona e deixe o agente liberar só as origens permitidas.";
    VpnRecommended = "ED-VPN-001", "Rede de origem pública configurada sem VPN ativa que a cubra.", "Prefira WireGuard/Headscale com MFA no servidor da VPN; evite RDP exposto na Internet.";
    FirewallUnmanaged = "ED-PORT-005", "O firewall do host não está sob gestão do agente; a restrição de origem vale só na autorização.", "Ative o firewalld (systemctl enable --now firewalld).";
    PortServerShared = "ED-PORT-006", "O servidor deste endpoint já atende outro endpoint e só escuta na porta dele.", "Remova um dos dois: KRdp e GRD headless atendem um endpoint por conta; GRD de sistema e xrdp, um por host. O servidor próprio atende vários.";
    CertPinMismatch = "ED-CERT-001", "O certificado fixado mudou.", "Compare as impressões fora de banda antes de refixar.";
    CertUntrusted = "ED-CERT-002", "Cadeia de certificado não confiável.", "Instale a CA corporativa ou fixe o certificado explicitamente.";
    CertHostnameMismatch = "ED-CERT-003", "O nome do host não confere com o certificado.", "Use o FQDN que consta no certificado.";
    CertTofuForbidden = "ED-CERT-004", "A política não permite fixar certificados não confiáveis.", "Use certificado emitido por CA ou pré-fixação via Control Plane.";
    AuthFailed = "ED-AUTH-001", "Falha de autenticação.", "Confira o usuário e a senha. Se a senha mudou no computador remoto, atualize a que está salva nesta conexão.";
    DirectoryUnavailable = "ED-DIR-001", "Conta de domínio não resolvida: controlador indisponível ou conta inexistente.", "Verifique a rede até o controlador de domínio e `everydeskctl domain status`.";
    AuthAccountRestricted = "ED-AUTH-002", "Conta expirada, bloqueada ou sem direito de logon remoto.", "Contate o administrador.";
    AuthRemoteLogonNotGranted = "ED-AUTH-003", "A conta não está liberada para o acesso remoto no computador remoto.", "No computador remoto, confirme a senha da conta para o acesso remoto: no EveryDesk, em Este computador › Status, com `everydeskctl account-password confirm` ou bloqueando e desbloqueando a tela uma vez. No Windows, a conta precisa do direito de logon pela Área de Trabalho Remota.";
    GwAuthFailed = "ED-GW-001", "Falha de autenticação no RD Gateway.", "";
    GwPolicyDenied = "ED-GW-002", "O RD Gateway negou o acesso pela política (CAP/RAP).", "A CAP do gateway libera contas; a RAP, computadores e portas. Com RAP no detalhe, o computador precisa estar no grupo dela, com o endereço na forma que ela espera (FQDN ou IP), e um computador fora do domínio entra por um grupo gerenciado pelo gateway: peça a liberação ao administrador do gateway.";
    GwCertificate = "ED-GW-003", "Certificado do RD Gateway inválido.", "";
    AudioInputUnsupported = "ED-AUD-001", "O backend não suporta microfone (AUDIO_INPUT) nesta versão.", "";
    AudioOutputUnsupported = "ED-AUD-002", "O backend não suporta saída de áudio (RDPSND) nesta versão.", "";
    MacDenial = "ED-SEL-001", "Negação SELinux/AppArmor detectada.", "Instale o módulo de política do EveryDesk.";
    PowerWillSuspend = "ED-PWR-001", "A política de energia suspenderá o host.", "Abra o assistente de energia.";
    BackendMissing = "ED-BKD-001", "Backend não instalado.", "";
    BackendVersionUnknown = "ED-BKD-002", "Não foi possível determinar a versão do backend.", "";
    BackendError = "ED-BKD-003", "O backend retornou erro.", "";
    BackendNoEventSource = "ED-BKD-004", "O backend não expõe eventos suficientes para verificação.", "";
    BackendModeUnavailable = "ED-BKD-005", "O backend não oferece este modo ou recurso neste host.", "Use outro backend ou endpoint; o diagnóstico mostra o motivo.";
    BackendBindUnsupported = "ED-BKD-006", "O backend não permite escolher o IP de escuta.", "Use '*' e restrinja a origem pelo firewall, ou escolha outro backend.";
    BackendNoNla = "ED-BKD-007", "O backend não oferece NLA: a senha só é pedida depois do TLS, na tela de login do servidor.", "Clientes EveryDesk recusam a conexão; use um backend com NLA ou apenas clientes Microsoft.";
    // Só de agentes anteriores à 1.0.0; fica no catálogo para o Control Plane ler os relatórios deles.
    BackendFeatureUnverified = "ED-BKD-008", "Recurso negociado entre o cliente e o servidor na conexão.", "";
    ProbeFailed = "ED-PRB-001", "Uma sonda de ambiente falhou.", "";
    MatrixSignatureInvalid = "ED-MTX-001", "Assinatura da matriz de compatibilidade inválida.", "Reinstale a matriz a partir do canal oficial.";
    MatrixInvalid = "ED-MTX-002", "Matriz de compatibilidade malformada.", "";
    MatrixNoTrustedKey = "ED-MTX-003", "Nenhuma chave confiável configurada para a matriz.", "";
    NetUnreachable = "ED-NET-001", "O host não respondeu na rede.", "Verifique a conexão, a VPN e se o host está ligado.";
    NetTimeout = "ED-NET-002", "Tempo esgotado durante a conexão.", "Verifique a rede e tente novamente.";
    NameResolution = "ED-NET-003", "Não foi possível resolver o nome do host.", "Confira o endereço ou o DNS da rede.";
    Protocol = "ED-PROTO-001", "Erro de protocolo RDP.", "Atualize o cliente ou o servidor e tente novamente.";
    NegotiationRefused = "ED-PROTO-002", "O servidor recusou a negociação de segurança (NLA).", "Se o computador acessado aceita a senha da conta (sem NLA), marque “Entrar com a senha da conta do computador” na conexão. Se não, habilite o NLA no servidor: o cliente não rebaixa a segurança por conta própria.";
    EngineUnsupported = "ED-ENG-001", "Recurso não suportado pelo motor RDP deste build.", "Use um build com o motor necessário.";
    VaultUnavailable = "ED-VLT-001", "Cofre de credenciais do sistema indisponível.", "A credencial vale só para esta sessão; verifique o chaveiro do sistema.";
    GatewayRequired = "ED-ROUTE-001", "A rota exige RD Gateway, mas o perfil não tem gateway configurado.", "Configure o gateway ou mude a preferência de rota.";
    Cancelled = "ED-CLI-001", "Operação cancelada pelo usuário.", "";
    ProfileInvalid = "ED-CLI-002", "Perfil de conexão inválido ou inexistente.", "Revise o perfil.";
    PinForbidden = "ED-CLI-003", "Fixação manual de certificado não permitida pela política.", "No perfil corporativo, a fixação vem do Control Plane.";
    UpdSignatureInvalid = "ED-UPD-001", "Manifesto de atualização sem assinatura válida de chave confiável.", "A atualização foi recusada; reinstale a partir do canal oficial.";
    UpdDowngradeRefused = "ED-UPD-002", "A versão oferecida é anterior à instalada e não há diretiva de rollback assinada.", "";
    UpdIntegrity = "ED-UPD-003", "O pacote baixado não confere com o tamanho ou o SHA-256 do manifesto assinado.", "Tente novamente; se persistir, reporte o canal de distribuição.";
    UpdStale = "ED-UPD-004", "Documento expirado ou mais antigo que o último aceito (possível replay).", "Confira o relógio do sistema e o canal de atualização.";
    UpdInstallFailed = "ED-UPD-005", "A instalação da atualização falhou; a versão anterior foi mantida ou restaurada.", "Consulte o log do instalador.";
    SessionExpiring = "ED-CLI-004", "A sessão vai expirar em breve.", "Salve o trabalho; ao expirar, a sessão é bloqueada e desconectada.";
    SessionExpired = "ED-CLI-005", "Sessão encerrada: o prazo do acesso terminou.", "Peça um novo acesso para continuar.";
    SessionIdle = "ED-CLI-006", "Sessão encerrada por inatividade.", "Conecte de novo quando precisar.";
    ViewOnly = "ED-CLI-007", "Modo somente visualização: teclado e mouse não são enviados ao host.", "";
    InputBlocked = "ED-CLI-008", "Este tipo de entrada está bloqueado pela política da sessão.", "";
    SshHostKeyChanged = "ED-SSH-001", "A chave do host SSH mudou.", "Compare a impressão fora de banda antes de aceitar; no perfil corporativo, a nova chave vem do Control Plane.";
    SshHostKeyUnknown = "ED-SSH-002", "Chave de host SSH desconhecida e a política não permite confiar no primeiro acesso.", "Pré-fixe a impressão da chave do host no perfil ou pelo Control Plane.";
    SshAuthFailed = "ED-SSH-003", "O servidor SSH recusou a autenticação.", "Confira o usuário e a senha ou a chave cadastrada no perfil.";
    SshKeyInvalid = "ED-SSH-004", "Chave privada SSH inválida ou ausente no cofre.", "Importe a chave em formato OpenSSH; ela fica no cofre do sistema.";
    SshTerminalForbidden = "ED-SSH-005", "A política não permite terminal SSH neste acesso.", "";
    SftpForbidden = "ED-SSH-006", "Transferência de arquivo bloqueada pela política.", "";
    SftpTooLarge = "ED-SSH-007", "Arquivo acima do limite de tamanho da política.", "";
    SftpLocalIo = "ED-SSH-008", "Falha ao ler ou gravar o arquivo local da transferência.", "Confira o caminho, as permissões e o espaço em disco.";
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for ReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        ReasonCode::from_code(&code)
            .ok_or_else(|| serde::de::Error::custom(format!("código desconhecido: {code}")))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn codes_are_unique_and_well_formed() {
        let mut seen = HashSet::new();
        for code in ReasonCode::ALL {
            assert!(seen.insert(code.code()), "código duplicado {}", code.code());
            assert!(code.code().starts_with("ED-"));
            assert!(!code.message().is_empty());
            assert_eq!(ReasonCode::from_code(code.code()), Some(*code));
        }
    }

    #[test]
    fn serializes_as_stable_code() {
        let json = serde_json::to_string(&ReasonCode::PrivModeUnavailable).unwrap();
        assert_eq!(json, "\"ED-PRIV-001\"");
        let back: ReasonCode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ReasonCode::PrivModeUnavailable);
        assert!(serde_json::from_str::<ReasonCode>("\"ED-XXX-999\"").is_err());
    }
}
