use crate::domain::value_objects::authorization::RoleCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    code: RoleCode,
    description: String,
}

impl Role {
    pub fn new(code: RoleCode, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }

    pub fn code(&self) -> RoleCode {
        self.code
    }

    pub fn description(&self) -> &str {
        &self.description
    }
}
