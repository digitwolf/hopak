//! Scoped RBAC permissions and principals re-exported from the common [`hopak_admin::perms`]
//! module so Web, TUI, CLI, MCP, iOS, and Android enforce one canonical permission model.

pub use hopak_admin::perms::{
    AdminSection, Permission, PermissionSet, Principal, SectionCapability, VaultScope,
};
