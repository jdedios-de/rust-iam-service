use chrono::{Duration, Utc};
use std::{net::IpAddr, sync::Arc};
use thiserror::Error;

use crate::{
    application::ports::{
        auth_rate_limiter::{AuthRateLimitScope, AuthRateLimiter, AuthRateLimiterError},
        invitation_repository::{
            CreateInvitation, InvitationRepository, InvitationRepositoryError,
        },
        invitation_token_generator::{InvitationTokenGenerationError, InvitationTokenGenerator},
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
}

pub struct InvitationDeliverySecret {
    pub invitation_id: uuid::Uuid,
    raw_token: String,
}

impl InvitationDeliverySecret {
    pub fn expose_to_delivery_adapter(&self) -> &str {
        &self.raw_token
    }
}

pub struct ManageInvitation<R, G, L> {
    repository: R,
    token_generator: G,
    rate_limiter: Arc<L>,
}

impl<R, G, L> ManageInvitation<R, G, L>
where
    R: InvitationRepository,
    G: InvitationTokenGenerator,
    L: AuthRateLimiter,
{
    pub fn new(repository: R, token_generator: G, rate_limiter: Arc<L>) -> Self {
        Self {
            repository,
            token_generator,
            rate_limiter,
        }
    }

    /// Creates a seven-day invitation. The raw token is returned only to the
    /// internal delivery boundary; it must never be serialized or logged.
    pub async fn create(
        &self,
        actor_id: IdentityId,
        organization_id: OrganizationId,
        email: &str,
        request_id: Option<String>,
    ) -> Result<InvitationDeliverySecret, ManageInvitationError> {
        let email = EmailAddress::new(email).map_err(|_| ManageInvitationError::InvalidEmail)?;
        let token = self
            .token_generator
            .generate()
            .map_err(map_generation_error)?;
        let expires_at = Utc::now() + Duration::days(7);
        let invitation_id = uuid::Uuid::new_v4();
        self.repository
            .create(CreateInvitation {
                id: invitation_id,
                actor_id,
                organization_id,
                email: email.as_str().to_owned(),
                token_hash: token.token_hash().to_vec(),
                expires_at,
                request_id,
            })
            .await
            .map_err(map_repository_error)?;
        Ok(InvitationDeliverySecret {
            invitation_id,
            raw_token: token.raw_token().to_owned(),
        })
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
            .accept(identity_id, email.as_str(), token_hash, request_id)
            .await
            .map_err(map_repository_error)
    }
}

fn map_generation_error(_: InvitationTokenGenerationError) -> ManageInvitationError {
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
        InvitationRepositoryError::Forbidden => ManageInvitationError::Forbidden,
        InvitationRepositoryError::NotFoundOrInvalid => ManageInvitationError::InvalidToken,
        InvitationRepositoryError::Persistence => ManageInvitationError::Unavailable,
    }
}
