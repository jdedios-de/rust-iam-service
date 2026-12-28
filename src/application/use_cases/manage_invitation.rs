use chrono::{Duration, Utc};
use std::{net::IpAddr, sync::Arc, time::Duration as StdDuration};
use thiserror::Error;

use crate::{
    application::ports::{
        auth_rate_limiter::{AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError},
        email_delivery::EmailMessage,
        invitation_repository::{
            CreateInvitation, InvitationRepository, InvitationRepositoryError, InvitationSummary,
        },
        invitation_token_generator::{InvitationTokenGenerationError, InvitationTokenGenerator},
        payload_encryptor::{PayloadEncryptionError, PayloadEncryptor},
    },
    domain::value_objects::{
        email_address::EmailAddress, identity_id::IdentityId, organization_id::OrganizationId,
    },
};

#[derive(Debug, Error)]
pub enum ManageInvitationError {
    #[error("The invitation email address is invalid")]
    InvalidEmail,
    #[error("The invitation token is invalid")]
    InvalidToken,
    #[error("The invitation request is rate limited")]
    RateLimited,
    #[error("Invitation service is unavailable")]
    Unavailable,
    #[error("The invitation operation is not permitted")]
    Forbidden,
    #[error("An active invitation already exists")]
    AlreadyPending,
    #[error("The organization has reached its pending invitation quota")]
    QuotaExceeded,
}

pub struct ManageInvitation<R, G, C> {
    repository: R,
    token_generator: G,
    rate_limiter: Arc<dyn AuthRateLimiter>,
    payload_encryptor: C,
    invitation_url_base: String,
}

impl<R, G, C> ManageInvitation<R, G, C>
where
    R: InvitationRepository,
    G: InvitationTokenGenerator,
    C: PayloadEncryptor,
{
    pub fn new(
        repository: R,
        token_generator: G,
        rate_limiter: Arc<dyn AuthRateLimiter>,
        payload_encryptor: C,
        invitation_url_base: String,
    ) -> Self {
        Self {
            repository,
            token_generator,
            rate_limiter,
            payload_encryptor,
            invitation_url_base,
        }
    }

    /// The invitation and encrypted email are committed atomically. The raw
    /// token exists only while constructing and encrypting the email body.
    pub async fn create(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
        email: &str,
        request_id: Option<String>,
    ) -> Result<uuid::Uuid, ManageInvitationError> {
        let email = EmailAddress::new(email).map_err(|_| ManageInvitationError::InvalidEmail)?;
        let actor_key = format!("actor:{}", actor_id.as_uuid());
        let organization_key = format!("organization:{}", organization_id.as_uuid());
        for (subject, limit) in [(&actor_key, 10), (&organization_key, 100)] {
            let allowed = self
                .rate_limiter
                .check_subject(
                    AuthRateLimitScope::InvitationCreation,
                    subject,
                    limit,
                    StdDuration::from_secs(3600),
                )
                .await
                .map_err(map_rate_limit_error)?;
            if !allowed {
                return Err(ManageInvitationError::RateLimited);
            }
        }
        let token = self
            .token_generator
            .generate()
            .map_err(map_generation_error)?;
        let invitation_id = uuid::Uuid::new_v4();
        let expires_at = Utc::now() + Duration::days(7);
        // Keep the bearer token in the URL fragment: browsers do not send
        // fragments in HTTP requests, avoiding proxy and server access logs.
        let separator = if self.invitation_url_base.contains('#') {
            "&"
        } else {
            "#"
        };
        let link = format!(
            "{}{}token={}",
            self.invitation_url_base,
            separator,
            token.raw_token()
        );
        let message = EmailMessage {
            recipient: email.as_str().to_owned(),
            subject: "You have been invited".to_owned(),
            text_body: format!(
                "You have been invited to join an organization. Sign in or create your account using the same email address, then accept this invitation: {}\n\nThis link expires in 7 days.",
                link
            ),
        };
        let plaintext =
            serde_json::to_vec(&message).map_err(|_| ManageInvitationError::Unavailable)?;
        let encrypted_email_payload = self
            .payload_encryptor
            .encrypt(&plaintext)
            .await
            .map_err(map_encryption_error)?;
        self.repository
            .create(CreateInvitation {
                id: invitation_id,
                actor_id,
                organization_id,
                email: email.as_str().to_owned(),
                token_hash: token.token_hash().to_vec(),
                expires_at,
                encrypted_email_payload,
                request_id,
            })
            .await
            .map_err(map_repository_error)?;
        Ok(invitation_id)
    }

    pub async fn list(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
    ) -> Result<Vec<InvitationSummary>, ManageInvitationError> {
        self.repository
            .list_for_organization(actor_id, organization_id)
            .await
            .map_err(map_repository_error)
    }

    pub async fn revoke(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
        invitation_id: uuid::Uuid,
        request_id: Option<String>,
    ) -> Result<(), ManageInvitationError> {
        self.repository
            .revoke(actor_id, organization_id, invitation_id, request_id)
            .await
            .map_err(map_repository_error)
    }

    pub async fn accept(
        &self,
        identity_id: IdentityId,
        email: &str,
        raw_token: &str,
        expected_auth_version: i64,
        client_ip: IpAddr,
        request_id: Option<String>,
    ) -> Result<OrganizationId, ManageInvitationError> {
        let email = EmailAddress::new(email).map_err(|_| ManageInvitationError::InvalidToken)?;
        if raw_token.len() != 64 || !raw_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ManageInvitationError::InvalidToken);
        }
        let allowed = self
            .rate_limiter
            .check(AuthRateLimitScope::InvitationAcceptance, client_ip)
            .await
            .map_err(map_rate_limit_error)?;
        if !allowed {
            return Err(ManageInvitationError::RateLimited);
        }
        let token_hash = self.token_generator.hash(raw_token);
        self.repository
            .accept(
                identity_id,
                email.as_str(),
                token_hash,
                expected_auth_version,
                request_id,
            )
            .await
            .map_err(map_repository_error)
    }
}

fn map_generation_error(_: InvitationTokenGenerationError) -> ManageInvitationError {
    ManageInvitationError::Unavailable
}
fn map_encryption_error(_: PayloadEncryptionError) -> ManageInvitationError {
    ManageInvitationError::Unavailable
}
fn map_rate_limit_error(error: AuthRateLimiterError) -> ManageInvitationError {
    match error {
        AuthRateLimiterError::Unavailable => ManageInvitationError::Unavailable,
    }
}
fn map_repository_error(error: InvitationRepositoryError) -> ManageInvitationError {
    match error {
        InvitationRepositoryError::AlreadyPending => ManageInvitationError::AlreadyPending,
        InvitationRepositoryError::QuotaExceeded => ManageInvitationError::QuotaExceeded,
        InvitationRepositoryError::Forbidden => ManageInvitationError::Forbidden,
        InvitationRepositoryError::NotFoundOrInvalid => ManageInvitationError::InvalidToken,
        InvitationRepositoryError::Persistence => ManageInvitationError::Unavailable,
    }
}
