//! Typed hub and Home Edge Shield DTOs re-exported from the common [`hopak_admin::hub_types`]
//! module so Web, TUI, MCP, iOS, and Android share one canonical wire contract.

pub use hopak_admin::hub_types::{
    EdgeBypassActionRequest, EdgeDnsActionRequest, EdgeExitSelectRequest, EdgeExtAddRequest,
    EdgeFailModeSetRequest, EdgeFeedsActionRequest, HubConfigSnapshot, HubEdgeConfig, HubEdgeSetupRequest,
    HubInitRequest, HubInitResult, HubJoinRequest, HubJoinResult, HubMemberConfig, HubNetcheckRequest,
    HubRekeyRequest, HubTunnelConfig, HubTunnelUpdateRequest,
};
