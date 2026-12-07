//! The WireGuard link itself, over route netlink: created when absent, its MTU set (DESIGN.md sections 5.1
//! and 5.6).
//!
//! Each call opens its own `rtnetlink` connection and drives it beside the request, so the library spawns
//! no task. Link messages carry no secret.

use rtnetlink::{Handle, LinkUnspec, LinkWireguard};

use crate::error::{EEXIST, KernelError, Request};
use crate::genl::REQUEST_TIMEOUT;

/// The smallest device MTU the backend sets: the IPv6 minimum, which is also the smallest mesh MTU a roster
/// may set and the device MTU of `hpk-gw0` with it (DESIGN.md section 5.6).
pub(crate) const MIN_MTU: u32 = 1280;

/// Whether a link existed before [`create`] was called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Created {
    /// The link was created now, with its MTU.
    Now,
    /// A link of that name was there already, of whatever kind.
    AlreadyThere,
}

/// Creates a WireGuard link with this name and MTU, unless a link of that name exists. The link is left
/// down: peers and endpoints are configured before it goes up (DESIGN.md section 5.2, "Creation").
pub(crate) async fn create(ifname: &str, mtu: u32) -> Result<Created, KernelError> {
    let message = LinkWireguard::new(ifname).mtu(mtu).build();
    let outcome = run(Request::CreateLink, |handle| handle.link().add(message).execute()).await;
    match outcome {
        Ok(()) => Ok(Created::Now),
        Err(KernelError::Refused { source, .. }) if source.raw_os_error() == Some(EEXIST) => {
            Ok(Created::AlreadyThere)
        }
        Err(error) => Err(error),
    }
}

/// Sets the MTU of the link with this name. The kernel does nothing when it is already that.
pub(crate) async fn set_mtu(ifname: &str, mtu: u32) -> Result<(), KernelError> {
    let message = LinkUnspec::new_with_name(ifname).mtu(mtu).build();
    run(Request::SetMtu, |handle| handle.link().set(message).execute()).await
}

/// Runs one request on a fresh connection, driving the connection until the request is answered.
async fn run<W, F>(request: Request, work: W) -> Result<(), KernelError>
where
    W: FnOnce(Handle) -> F,
    F: Future<Output = Result<(), rtnetlink::Error>>,
{
    let (connection, handle, _unsolicited) =
        rtnetlink::new_connection().map_err(|source| KernelError::Socket { source })?;
    let work = work(handle);
    let answered = async {
        // CANCELLATION SAFETY: `work` and `connection` belong to this single-shot netlink connection and
        // are both dropped once either finishes; cancelling the losing branch discards no shared state.
        tokio::select! {
            biased;
            outcome = work => outcome.map_err(|error| from_rtnetlink(request, error)),
            // The connection ends only when every handle is gone, and the request holds one; ending first
            // means its socket failed.
            () = connection => Err(KernelError::Reply {
                request,
                problem: "never came: the connection ended",
            }),
        }
    };
    tokio::time::timeout(REQUEST_TIMEOUT, answered)
        .await
        .map_err(|_elapsed| KernelError::TimedOut {
            request,
            timeout_ms: u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
        })?
}

/// Keeps the kernel's errno where `rtnetlink` reports one, so that the mapping onto `WgError` sees it.
fn from_rtnetlink(request: Request, error: rtnetlink::Error) -> KernelError {
    match error {
        rtnetlink::Error::NetlinkError(message) if message.code.is_some() => KernelError::Refused {
            request,
            source: message.to_io(),
        },
        other => KernelError::Link {
            request,
            source: Box::new(other),
        },
    }
}
