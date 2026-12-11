#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityStatus {
    Active,
    Locked,
    Disabled,
}

impl IdentityStatus {
    pub fn can_authenticate(&self) -> bool {
        matches!(self, Self::Active)
    }
}
