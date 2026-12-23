use rocket::{
    Request, State,
    http::Status,
    request::{FromRequest, Outcome},
};
use uuid::Uuid;

use crate::{
    application::ports::{
        authorization_repository::{AuthorizationRepository, AuthorizationRepositoryError},
        token_verifier::TokenVerifier,
    },
    domain::{
        entities::authorization_principal::AuthorizationPrincipal,
        value_objects::{
            authorization::PermissionCode, identity_id::IdentityId, organization_id::OrganizationId,
        },
    },
    interfaces::http::app_state::AppState,
};

/// An authenticated identity with current permissions in one active tenant.
pub struct TenantAuthorization {
    principal: AuthorizationPrincipal,
}

impl TenantAuthorization {
    pub fn principal(&self) -> &AuthorizationPrincipal {
        &self.principal
    }

    /// Check a tenant-scoped permission. Platform permissions are never
    /// accepted by this tenant guard.
    pub fn require(&self, permission: PermissionCode) -> Result<(), Status> {
        if self.principal.has_permission(permission) {
            Ok(())
        } else {
            Err(Status::Forbidden)
        }
    }
}

#[derive(Debug)]
pub enum TenantAuthorizationError {
    MissingOrInvalidToken,
    MissingOrInvalidOrganization,
    InactiveMembershipOrIdentity,
    AuthorizationUnavailable,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for TenantAuthorization {
    type Error = TenantAuthorizationError;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let token = match request
            .headers()
            .get_one("Authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
        {
            Some(token) if !token.is_empty() => token,
            _ => {
                return Outcome::Error((
                    Status::Unauthorized,
                    TenantAuthorizationError::MissingOrInvalidToken,
                ));
            }
        };

        let organization_id = match request
            .headers()
            .get_one("X-Organization-ID")
            .and_then(|value| Uuid::parse_str(value).ok())
        {
            Some(id) => OrganizationId::new(id),
            None => {
                return Outcome::Error((
                    Status::BadRequest,
                    TenantAuthorizationError::MissingOrInvalidOrganization,
                ));
            }
        };

        let state = match request.guard::<&State<AppState>>().await {
            Outcome::Success(state) => state,
            _ => {
                return Outcome::Error((
                    Status::InternalServerError,
                    TenantAuthorizationError::AuthorizationUnavailable,
                ));
            }
        };

        let verified = match state.token_verifier.verify(token) {
            Ok(verified) => verified,
            Err(_) => {
                return Outcome::Error((
                    Status::Unauthorized,
                    TenantAuthorizationError::MissingOrInvalidToken,
                ));
            }
        };

        let identity_id = IdentityId::new(verified.identity_id);
        let identity = match state.identity_repository.find_by_id(&identity_id).await {
            Ok(Some(identity))
                if identity.can_authenticate()
                    && identity.user_id().as_uuid() == verified.user_id
                    && identity.auth_version() == verified.auth_version =>
            {
                identity
            }
            Ok(Some(_)) | Ok(None) => {
                return Outcome::Error((
                    Status::Unauthorized,
                    TenantAuthorizationError::MissingOrInvalidToken,
                ));
            }
            Err(_) => {
                return Outcome::Error((
                    Status::ServiceUnavailable,
                    TenantAuthorizationError::AuthorizationUnavailable,
                ));
            }
        };
        let _ = identity;
        let repository: &dyn AuthorizationRepository = state.authorization_repository.as_ref();

        match repository
            .load_tenant_principal(&identity_id, &organization_id, verified.auth_version)
            .await
        {
            Ok(Some(principal)) => Outcome::Success(Self { principal }),
            Ok(None) => Outcome::Error((
                Status::Forbidden,
                TenantAuthorizationError::InactiveMembershipOrIdentity,
            )),
            Err(
                AuthorizationRepositoryError::Persistence
                | AuthorizationRepositoryError::Unexpected,
            ) => Outcome::Error((
                Status::ServiceUnavailable,
                TenantAuthorizationError::AuthorizationUnavailable,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::value_objects::authorization::RoleCode;

    fn tenant_authorization(permissions: Vec<PermissionCode>) -> TenantAuthorization {
        TenantAuthorization {
            principal: AuthorizationPrincipal::new(
                IdentityId::generate(),
                OrganizationId::generate(),
                vec![RoleCode::User],
                permissions,
            ),
        }
    }

    #[test]
    fn allows_a_permission_loaded_for_the_tenant() {
        let authorization = tenant_authorization(vec![PermissionCode::IdentityReadSelf]);

        assert_eq!(
            authorization.require(PermissionCode::IdentityReadSelf),
            Ok(())
        );
    }

    #[test]
    fn denies_a_tenant_permission_not_granted_to_the_principal() {
        let authorization = tenant_authorization(vec![]);

        assert_eq!(
            authorization.require(PermissionCode::IdentityReadAny),
            Err(Status::Forbidden)
        );
    }

    #[test]
    fn tenant_guard_never_accepts_platform_permissions() {
        let authorization = tenant_authorization(vec![PermissionCode::RoleAssign]);

        assert_eq!(
            authorization.require(PermissionCode::RoleAssign),
            Err(Status::Forbidden)
        );
    }
}
