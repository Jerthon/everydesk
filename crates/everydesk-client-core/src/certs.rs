use everydesk_core::ReasonCode;
use everydesk_core::cert::{
    self, CertDecision, CertPolicy, format_fingerprint, normalize_fingerprint,
};
use everydesk_rdp::{CertContext, CertTarget, PeerCertificate};
use serde::Serialize;
use uuid::Uuid;

use crate::prompt::{PinRequest, UserPrompt};

/// O que a UI precisa para explicar o bloqueio, com as impressões lado a lado quando o
/// certificado fixado mudou.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateIssue {
    pub target: CertTarget,
    pub presented_sha256: String,
    pub pinned_sha256: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: Option<i64>,
    pub not_after_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CertOutcome {
    Accept {
        /// Impressão normalizada que a pessoa acabou de fixar; o chamador grava no perfil.
        pinned_now: Option<String>,
    },
    Reject {
        code: ReasonCode,
        issue: CertificateIssue,
    },
}

/// Política do certificado do gateway: validação independente da do host (SEC-12).
pub(crate) fn gateway_policy(pin: Option<String>) -> CertPolicy {
    pin.map_or(CertPolicy::SystemCa, |sha256| CertPolicy::Pinned { sha256 })
}

/// Não há caminho de "aceitar mesmo assim": confiável, fixado explicitamente ou recusado.
pub(crate) async fn evaluate(
    policy: &CertPolicy,
    cert: &PeerCertificate,
    ctx: &CertContext,
    allow_tofu: bool,
    profile_id: Uuid,
    prompt: &dyn UserPrompt,
) -> CertOutcome {
    let reject = |code: ReasonCode| CertOutcome::Reject {
        code: match ctx.target {
            CertTarget::Host => code,
            CertTarget::Gateway => ReasonCode::GwCertificate,
        },
        issue: issue(policy, cert, ctx.target),
    };
    match cert::decide(policy, &cert.presented(), allow_tofu) {
        CertDecision::Accept => CertOutcome::Accept { pinned_now: None },
        CertDecision::Reject(code) => reject(code),
        CertDecision::OfferPin { sha256 } => {
            let confirmed = prompt
                .confirm_pin(PinRequest {
                    profile_id,
                    target: ctx.target,
                    server_name: ctx.server_name.clone(),
                    sha256: format_fingerprint(&sha256),
                    subject: cert.subject.clone(),
                    issuer: cert.issuer.clone(),
                    not_before_unix: cert.not_before_unix,
                    not_after_unix: cert.not_after_unix,
                })
                .await;
            if confirmed {
                CertOutcome::Accept {
                    pinned_now: Some(normalize_fingerprint(&sha256)),
                }
            } else {
                reject(ReasonCode::CertUntrusted)
            }
        }
    }
}

fn issue(policy: &CertPolicy, cert: &PeerCertificate, target: CertTarget) -> CertificateIssue {
    CertificateIssue {
        target,
        presented_sha256: format_fingerprint(&cert.sha256),
        pinned_sha256: match policy {
            CertPolicy::Pinned { sha256 } => Some(format_fingerprint(sha256)),
            CertPolicy::SystemCa | CertPolicy::EnterpriseCa { .. } => None,
        },
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        not_before_unix: cert.not_before_unix,
        not_after_unix: cert.not_after_unix,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use everydesk_rdp::fake::FakeScript;

    use super::*;
    use crate::prompt::{CredentialRequest, PromptedCredential};

    struct PinPrompt {
        answer: bool,
        asked: Mutex<Vec<PinRequest>>,
    }

    impl PinPrompt {
        fn new(answer: bool) -> Self {
            Self {
                answer,
                asked: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl UserPrompt for PinPrompt {
        async fn credentials(&self, _request: CredentialRequest) -> Option<PromptedCredential> {
            None
        }

        async fn confirm_pin(&self, request: PinRequest) -> bool {
            self.asked.lock().unwrap().push(request);
            self.answer
        }
    }

    fn ctx(target: CertTarget) -> CertContext {
        CertContext {
            target,
            server_name: "pc.empresa.example".to_owned(),
            port: 3389,
        }
    }

    #[tokio::test]
    async fn trusted_chain_needs_no_prompt() {
        let prompt = PinPrompt::new(true);
        let cert = FakeScript::trusted_certificate("ok");
        let out = evaluate(
            &CertPolicy::SystemCa,
            &cert,
            &ctx(CertTarget::Host),
            true,
            Uuid::nil(),
            &prompt,
        )
        .await;
        assert_eq!(out, CertOutcome::Accept { pinned_now: None });
        assert!(prompt.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn self_signed_is_pinned_only_after_explicit_confirmation() {
        let cert = FakeScript::self_signed_certificate("krdp");
        let yes = PinPrompt::new(true);
        let out = evaluate(
            &CertPolicy::SystemCa,
            &cert,
            &ctx(CertTarget::Host),
            true,
            Uuid::nil(),
            &yes,
        )
        .await;
        assert_eq!(
            out,
            CertOutcome::Accept {
                pinned_now: Some(cert.sha256.clone())
            }
        );
        assert_eq!(
            yes.asked.lock().unwrap()[0].sha256,
            format_fingerprint(&cert.sha256)
        );

        let no = PinPrompt::new(false);
        let out = evaluate(
            &CertPolicy::SystemCa,
            &cert,
            &ctx(CertTarget::Host),
            true,
            Uuid::nil(),
            &no,
        )
        .await;
        assert!(matches!(
            out,
            CertOutcome::Reject {
                code: ReasonCode::CertUntrusted,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn changed_pin_blocks_and_shows_both_fingerprints() {
        let pinned = FakeScript::self_signed_certificate("antigo");
        let presented = FakeScript::self_signed_certificate("novo");
        let policy = CertPolicy::Pinned {
            sha256: pinned.sha256.clone(),
        };
        let prompt = PinPrompt::new(true);
        let out = evaluate(
            &policy,
            &presented,
            &ctx(CertTarget::Host),
            true,
            Uuid::nil(),
            &prompt,
        )
        .await;
        let CertOutcome::Reject { code, issue } = out else {
            panic!("certificado trocado foi aceito");
        };
        assert_eq!(code, ReasonCode::CertPinMismatch);
        assert_eq!(
            issue.pinned_sha256,
            Some(format_fingerprint(&pinned.sha256))
        );
        assert_eq!(
            issue.presented_sha256,
            format_fingerprint(&presented.sha256)
        );
        assert!(
            prompt.asked.lock().unwrap().is_empty(),
            "refixar exige ação explícita fora do fluxo"
        );
    }

    #[tokio::test]
    async fn corporate_policy_never_offers_tofu() {
        let prompt = PinPrompt::new(true);
        let cert = FakeScript::self_signed_certificate("grd");
        let out = evaluate(
            &CertPolicy::SystemCa,
            &cert,
            &ctx(CertTarget::Host),
            false,
            Uuid::nil(),
            &prompt,
        )
        .await;
        assert!(matches!(
            out,
            CertOutcome::Reject {
                code: ReasonCode::CertTofuForbidden,
                ..
            }
        ));
        assert!(prompt.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn hostname_mismatch_has_no_override() {
        let prompt = PinPrompt::new(true);
        let mut cert = FakeScript::trusted_certificate("outro-nome");
        cert.hostname_matches = false;
        let out = evaluate(
            &CertPolicy::SystemCa,
            &cert,
            &ctx(CertTarget::Host),
            true,
            Uuid::nil(),
            &prompt,
        )
        .await;
        assert!(matches!(
            out,
            CertOutcome::Reject {
                code: ReasonCode::CertHostnameMismatch,
                ..
            }
        ));
        assert!(prompt.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gateway_rejections_use_gateway_code() {
        let prompt = PinPrompt::new(false);
        let cert = FakeScript::self_signed_certificate("gw");
        let out = evaluate(
            &gateway_policy(None),
            &cert,
            &ctx(CertTarget::Gateway),
            true,
            Uuid::nil(),
            &prompt,
        )
        .await;
        assert!(matches!(
            out,
            CertOutcome::Reject {
                code: ReasonCode::GwCertificate,
                ..
            }
        ));
        let pinned = gateway_policy(Some(cert.sha256.clone()));
        let out = evaluate(
            &pinned,
            &cert,
            &ctx(CertTarget::Gateway),
            false,
            Uuid::nil(),
            &prompt,
        )
        .await;
        assert_eq!(out, CertOutcome::Accept { pinned_now: None });
    }
}
