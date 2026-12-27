//! Conferência final pelo PAM (SPEC §6.18, passo 4). Depois do NLA, a senha que o cliente delega
//! pelo CredSSP passa por `pam_authenticate` e `pam_acct_mgmt` no serviço `everydesk-rdp`, para o
//! titular. O hash NT só abre a porta do NLA: conta bloqueada ou expirada, hash plantado e hash de
//! senha antiga param aqui.

use std::net::IpAddr;
use std::path::PathBuf;

use async_trait::async_trait;
use everydesk_pam_client::{PamCheck, PamError, RDP_SERVICE, verify_password};
use ironrdp_server::{
    CredentialDecision, CredentialValidationError, CredentialValidator, Credentials,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// A tarefa da conexão acompanha: aceita, a conexão vira a sessão do titular; recusada, conta no
/// limite de falhas, porque quem tem o hash ainda pode tentar adivinhar a senha por aqui.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pending,
    Accepted,
    Refused,
}

pub struct PamValidator {
    owner: String,
    rhost: String,
    confdir: Option<PathBuf>,
    verdict: watch::Sender<Verdict>,
}

impl PamValidator {
    pub fn new(
        owner: &str,
        peer: IpAddr,
        confdir: Option<PathBuf>,
        verdict: watch::Sender<Verdict>,
    ) -> Self {
        Self {
            owner: owner.to_owned(),
            rhost: peer.to_string(),
            confdir,
            verdict,
        }
    }
}

/// A conta delegada é a do titular. O acceptor separa o domínio NetBIOS e o sufixo UPN que o cliente
/// escreveu, e o titular de domínio aparece como `conta@domínio` quando o SSSD qualifica o nome (T-191).
/// Sem diferença de caixa, como no AD: a senha o PAM confere com o nome do titular.
fn same_account(owner: &str, delegated: &str) -> bool {
    let account = owner.split_once('@').map_or(owner, |(account, _)| account);
    account.eq_ignore_ascii_case(delegated)
}

#[async_trait]
impl CredentialValidator for PamValidator {
    async fn validate(
        &self,
        credentials: &Credentials,
    ) -> Result<CredentialDecision, CredentialValidationError> {
        // O NLA aceitou a conta do titular; credencial delegada de outra conta é tentativa de troca.
        if !same_account(&self.owner, &credentials.username) {
            tracing::warn!(rhost = %self.rhost, "credencial delegada de outra conta; conexão recusada");
            self.verdict.send_replace(Verdict::Refused);
            return Ok(CredentialDecision::Reject);
        }
        let owner = self.owner.clone();
        let rhost = self.rhost.clone();
        let confdir = self.confdir.clone();
        let password = Zeroizing::new(credentials.password.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            let check = PamCheck {
                service: RDP_SERVICE,
                user: &owner,
                rhost: Some(&rhost),
                confdir: confdir.as_deref(),
            };
            verify_password(&check, &password)
        })
        .await
        .map_err(CredentialValidationError::new)?;
        match outcome {
            Ok(()) => {
                tracing::info!(rhost = %self.rhost, "senha delegada conferida pelo PAM");
                self.verdict.send_replace(Verdict::Accepted);
                Ok(CredentialDecision::Accept)
            }
            Err(e @ PamError::Refused { .. }) => {
                tracing::warn!(rhost = %self.rhost, error = %e, "PAM recusou a senha delegada");
                self.verdict.send_replace(Verdict::Refused);
                Ok(CredentialDecision::Reject)
            }
            Err(e) => {
                tracing::error!(rhost = %self.rhost, error = %e, "conferência pelo PAM falhou");
                Err(CredentialValidationError::new(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_account_is_the_owner_with_or_without_the_domain() {
        assert!(same_account("maria", "maria"));
        assert!(same_account("maria@everydesk.test", "maria"));
        assert!(same_account("maria@everydesk.test", "MARIA"));
        assert!(!same_account("maria", "mariana"));
        assert!(!same_account("maria@everydesk.test", "joana"));
        assert!(!same_account("maria", ""));
    }
}
