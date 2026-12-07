//! A generic netlink socket of our own, for the WireGuard family.
//!
//! `nl-wireguard` and `genetlink` sit on `netlink-proto`, whose codec logs every message it sends and
//! receives with `{:?}` at trace level and the raw bytes of a datagram it cannot decode at error level. A
//! WireGuard message holds the device's private key and the peers' preshared keys as plain arrays, in what
//! is sent and in every dump, so that path could write them to a log, and its buffers are never wiped
//! (DESIGN.md section 5.1, decision-log row in section 18). This socket keeps both buffers in our hands:
//!
//! - a request is written into a buffer that is zeroed on drop, and the message it was built from is wiped
//!   at once;
//! - each received datagram is zeroed as soon as it has been parsed, and parsed dumps are wiped on drop;
//! - `NETLINK_CAP_ACK` keeps the kernel from echoing a refused request, keys included, in its error.
//!
//! The socket is connected to the kernel, so no other process can send to it, and every wait is under
//! [`REQUEST_TIMEOUT`].

use std::fmt::Debug;
use std::ops::Deref;
use std::time::Duration;

use netlink_packet_core::{
    Emitable, NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    ParseableParametrized,
};
use netlink_packet_generic::ctrl::nlas::GenlCtrlAttrs;
use netlink_packet_generic::ctrl::{GenlCtrl, GenlCtrlCmd};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use netlink_packet_wireguard::WireguardMessage;
use netlink_sys::protocols::NETLINK_GENERIC;
use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket};
use zeroize::{Zeroize, Zeroizing};

use crate::dump::WireguardDump;
use crate::error::{ENOENT, KernelError, Request};
use crate::message;

/// How long the kernel may take to answer one request completely.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest request sent. The peers attribute is nested, and a nested attribute's length is 16 bits, so a
/// longer message could not be encoded. It holds about 1300 allowed addresses of one peer.
pub(crate) const MAX_REQUEST_LEN: usize = 60 * 1024;

/// The receive buffer. The kernel builds a dump in datagrams of at most 32 KiB (`netlink_dump`), and an
/// acknowledgement under `NETLINK_CAP_ACK` is 36 bytes.
const RECEIVE_LEN: usize = 64 * 1024;

/// The length of a netlink message header.
const HEADER_LEN: usize = 16;

/// How a request is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// One acknowledgement, after any replies.
    Ack,
    /// A dump, which ends with `NLMSG_DONE`.
    Dump,
}

/// The replies to one request. They are wiped when the value is dropped, which also covers replies collected
/// by a wait that timed out: a dump holds the device's private key and every peer's preshared key.
pub(crate) struct Replies<F> {
    items: Vec<F>,
    wipe: fn(&mut F),
}

/// The replies of a dump of the device, parsed directly without copying secret keys.
pub(crate) type Dump = Replies<WireguardDump>;

impl<F> Replies<F> {
    fn new(wipe: fn(&mut F)) -> Self {
        Self {
            items: Vec::new(),
            wipe,
        }
    }
}

impl<F> Deref for Replies<F> {
    type Target = [F];

    fn deref(&self) -> &[F] {
        &self.items
    }
}

impl<F> Drop for Replies<F> {
    fn drop(&mut self) {
        self.items.iter_mut().for_each(self.wipe);
    }
}

/// Wipes the keys of a message it borrows when it is dropped, on every path out of a function.
struct Wiped<'a>(&'a mut WireguardMessage);

impl Drop for Wiped<'_> {
    fn drop(&mut self) {
        message::wipe(self.0);
    }
}

/// Wipes an owned netlink message payload on drop (covering both normal completion and unwinds).
struct WipeNetlink<S> {
    message: NetlinkMessage<GenlMessage<S>>,
    wipe: fn(&mut S),
}

impl<S> Drop for WipeNetlink<S> {
    fn drop(&mut self) {
        if let NetlinkPayload::InnerMessage(inner) = &mut self.message.payload {
            (self.wipe)(&mut inner.payload);
        }
    }
}

/// A connected generic netlink socket and the number of the WireGuard family.
pub(crate) struct Genl {
    socket: TokioSocket,
    /// The family number, resolved at the first request. The kernel loads the module when the first
    /// WireGuard link is created, so it may not exist when the backend is opened.
    family: Option<u16>,
    sequence: u32,
}

impl Genl {
    /// Opens the socket. It must run inside a Tokio runtime with I/O enabled.
    pub(crate) fn open() -> Result<Self, KernelError> {
        let mut socket =
            TokioSocket::new(NETLINK_GENERIC).map_err(|source| KernelError::Socket { source })?;
        let raw = socket.socket_mut();
        raw.bind_auto().map_err(|source| KernelError::Socket { source })?;
        raw.connect(&SocketAddr::new(0, 0))
            .map_err(|source| KernelError::Socket { source })?;
        raw.set_cap_ack(true)
            .map_err(|source| KernelError::Socket { source })?;
        Ok(Self {
            socket,
            family: None,
            sequence: 0,
        })
    }

    /// Sends a set-device request and waits for its acknowledgement. The message is wiped before this
    /// returns, whatever the outcome, and also when the wait is abandoned: before the family is known, the
    /// message stays the caller's and a guard wipes it; after, the send buffer is its only copy.
    pub(crate) async fn set(
        &mut self,
        request: Request,
        message: &mut WireguardMessage,
    ) -> Result<(), KernelError> {
        let guard = Wiped(message);
        let family = self.family().await?;
        // Moves the attribute list out, which copies no key; the guard keeps an empty message.
        let empty = WireguardMessage {
            cmd: guard.0.cmd,
            attributes: Vec::new(),
        };
        let mut message = GenlMessage::from_payload(std::mem::replace(guard.0, empty));
        drop(guard);
        message.set_resolved_family_id(family);
        self.exchange::<WireguardMessage, WireguardDump>(request, message, Answer::Ack, message::wipe, |_| {})
            .await
            .map(drop)
    }

    /// Dumps the device. A dump that a change to the device interrupted is reported as such, so that the
    /// caller can read again.
    pub(crate) async fn dump(&mut self, ifname: &str) -> Result<(Dump, bool), KernelError> {
        let family = self.family().await?;
        let mut message = GenlMessage::from_payload(message::get_device(ifname));
        message.set_resolved_family_id(family);
        self.exchange::<WireguardMessage, WireguardDump>(
            Request::ReadDevice,
            message,
            Answer::Dump,
            message::wipe,
            |_| {},
        )
        .await
    }

    /// The number of the WireGuard family, asked of the controller the first time.
    async fn family(&mut self) -> Result<u16, KernelError> {
        if let Some(family) = self.family {
            return Ok(family);
        }
        let request = GenlMessage::from_payload(GenlCtrl {
            cmd: GenlCtrlCmd::GetFamily,
            nlas: vec![GenlCtrlAttrs::FamilyName(WireguardMessage::family_name().into())],
        });
        let replies = match self
            .exchange::<GenlCtrl, GenlCtrl>(Request::ResolveFamily, request, Answer::Ack, |_| {}, |_| {})
            .await
        {
            Ok((replies, _)) => replies,
            Err(KernelError::Refused { source, .. }) if source.raw_os_error() == Some(ENOENT) => {
                return Err(KernelError::NoFamily);
            }
            Err(error) => return Err(error),
        };
        let family = replies
            .iter()
            .flat_map(|reply| &reply.nlas)
            .find_map(|nla| match nla {
                GenlCtrlAttrs::FamilyId(id) => Some(*id),
                _ => None,
            })
            .ok_or(KernelError::Reply {
                request: Request::ResolveFamily,
                problem: "has no family number",
            })?;
        self.family = Some(family);
        Ok(family)
    }

    /// Sends one request and collects its replies until the acknowledgement or the end of the dump.
    async fn exchange<S, R>(
        &mut self,
        request: Request,
        payload: GenlMessage<S>,
        answer: Answer,
        wipe_send: fn(&mut S),
        wipe_recv: fn(&mut R),
    ) -> Result<(Replies<R>, bool), KernelError>
    where
        S: GenlFamily + Emitable + Debug,
        R: ParseableParametrized<[u8], GenlHeader> + Debug,
    {
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        let flags = match answer {
            Answer::Ack => NLM_F_REQUEST | NLM_F_ACK,
            Answer::Dump => NLM_F_REQUEST | NLM_F_DUMP,
        };
        let mut guarded = WipeNetlink {
            message: NetlinkMessage::from(payload),
            wipe: wipe_send,
        };
        guarded.message.header.flags = flags;
        guarded.message.header.sequence_number = sequence;
        guarded.message.finalize();
        let bytes = encode(request, &guarded.message);
        drop(guarded);
        let bytes = bytes?;
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.talk(request, &bytes, sequence, answer, wipe_recv),
        )
        .await
        .map_err(|_elapsed| KernelError::TimedOut {
            request,
            timeout_ms: u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
        })?
    }

    /// Sends the request and reads until its last reply. Replies to an earlier request whose wait timed out
    /// are recognised by their sequence number and skipped.
    async fn talk<R>(
        &mut self,
        request: Request,
        bytes: &[u8],
        sequence: u32,
        answer: Answer,
        wipe: fn(&mut R),
    ) -> Result<(Replies<R>, bool), KernelError>
    where
        R: ParseableParametrized<[u8], GenlHeader> + Debug,
    {
        self.socket
            .send(bytes)
            .await
            .map_err(|source| KernelError::Io { request, source })?;
        let mut replies = Replies::new(wipe);
        let mut interrupted = false;
        let mut buffer = Zeroizing::new(Vec::with_capacity(RECEIVE_LEN));
        loop {
            buffer.clear();
            self.socket
                .recv(&mut *buffer)
                .await
                .map_err(|source| KernelError::Io { request, source })?;
            let outcome = read_datagram(request, &buffer, sequence, answer, &mut replies, &mut interrupted);
            buffer.as_mut_slice().zeroize();
            match outcome {
                Ok(true) => return Ok((replies, interrupted)),
                Ok(false) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Serialises a request into a buffer that is zeroed when it is dropped.
fn encode<F>(
    request: Request,
    message: &NetlinkMessage<GenlMessage<F>>,
) -> Result<Zeroizing<Vec<u8>>, KernelError>
where
    F: GenlFamily + Emitable + Debug,
{
    let len = message.buffer_len();
    if len > MAX_REQUEST_LEN {
        return Err(KernelError::TooLarge { request, len });
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    message.serialize(&mut bytes);
    Ok(bytes)
}

/// Parses the messages of one datagram into `replies`. `Ok(true)` once the request is answered.
fn read_datagram<F>(
    request: Request,
    datagram: &[u8],
    sequence: u32,
    answer: Answer,
    replies: &mut Replies<F>,
    interrupted: &mut bool,
) -> Result<bool, KernelError>
where
    F: ParseableParametrized<[u8], GenlHeader> + Debug,
{
    let mut rest = datagram;
    while !rest.is_empty() {
        let len = rest
            .first_chunk::<4>()
            .map(|len| u32::from_ne_bytes(*len))
            .and_then(|len| usize::try_from(len).ok())
            .filter(|len| (HEADER_LEN..=rest.len()).contains(len))
            .ok_or(KernelError::Reply {
                request,
                problem: "holds a message whose length does not fit the datagram",
            })?;
        let (one, after) = rest.split_at_checked(len).ok_or(KernelError::Reply {
            request,
            problem: "holds a message whose length does not fit the datagram",
        })?;
        // Messages are aligned to 4 bytes; the last one may end the datagram without padding.
        rest = after.get(len.next_multiple_of(4) - len..).unwrap_or(&[]);
        // A reply to an earlier request, whose wait timed out, is skipped before it is parsed: a dump holds
        // the keys, and a parsed copy would not be ours to wipe. Nor does one we cannot parse fail this one.
        if !is_ours(one, sequence) {
            continue;
        }
        let message = NetlinkMessage::<GenlMessage<F>>::deserialize(one)
            .map_err(|source| KernelError::Decode { request, source })?;
        if message.header.flags & NLM_F_DUMP_INTR != 0 {
            *interrupted = true;
        }
        match message.payload {
            NetlinkPayload::InnerMessage(inner) => replies.items.push(inner.payload),
            NetlinkPayload::Error(error) => {
                return match error.code {
                    None => Ok(true),
                    Some(_) => Err(KernelError::Refused {
                        request,
                        source: error.to_io(),
                    }),
                };
            }
            NetlinkPayload::Done(done) => {
                return match (done.code, answer) {
                    (0, Answer::Dump) => Ok(true),
                    (0, Answer::Ack) => Err(KernelError::Reply {
                        request,
                        problem: "ends a dump that was not asked for",
                    }),
                    (code, _) => Err(KernelError::Refused {
                        request,
                        source: std::io::Error::from_raw_os_error(code.saturating_abs()),
                    }),
                };
            }
            NetlinkPayload::Noop => {}
            NetlinkPayload::Overrun(_) => {
                return Err(KernelError::Reply {
                    request,
                    problem: "was lost to an overrun",
                });
            }
            // `NetlinkPayload` is foreign and `#[non_exhaustive]`.
            _ => {
                return Err(KernelError::Reply {
                    request,
                    problem: "holds a message of an unknown kind",
                });
            }
        }
    }
    Ok(false)
}

/// Whether a message, header included, answers the request with this sequence number: bytes 8 to 11 of
/// the header, in the host's byte order.
fn is_ours(message: &[u8], sequence: u32) -> bool {
    message
        .get(8..12)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .is_some_and(|bytes| u32::from_ne_bytes(bytes) == sequence)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DoneMessage, ErrorMessage, NetlinkHeader};
    use netlink_packet_wireguard::{WireguardAttribute, WireguardCmd};

    use super::*;

    fn bytes_of(message: &mut NetlinkMessage<GenlMessage<WireguardMessage>>) -> Vec<u8> {
        message.finalize();
        let mut bytes = vec![0; message.buffer_len()];
        message.serialize(&mut bytes);
        bytes
    }

    fn reply(sequence: u32, attributes: Vec<WireguardAttribute>) -> Vec<u8> {
        let mut payload = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes,
        });
        payload.set_resolved_family_id(30);
        let mut message = NetlinkMessage::from(payload);
        message.header.sequence_number = sequence;
        bytes_of(&mut message)
    }

    fn control(sequence: u32, payload: NetlinkPayload<GenlMessage<WireguardMessage>>) -> Vec<u8> {
        let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload);
        message.header.sequence_number = sequence;
        bytes_of(&mut message)
    }

    fn done(sequence: u32, code: i32) -> Vec<u8> {
        let mut done = DoneMessage::default();
        done.code = code;
        control(sequence, NetlinkPayload::Done(done))
    }

    fn ack(sequence: u32, code: i32) -> Vec<u8> {
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(code);
        error.header = vec![0; 16];
        control(sequence, NetlinkPayload::Error(error))
    }

    fn read(datagram: &[u8], answer: Answer) -> (Result<bool, KernelError>, Replies<WireguardDump>, bool) {
        let mut replies = Replies::new(|_| {});
        let mut interrupted = false;
        let outcome = read_datagram(
            Request::ReadDevice,
            datagram,
            7,
            answer,
            &mut replies,
            &mut interrupted,
        );
        (outcome, replies, interrupted)
    }

    #[test]
    fn replies_are_wiped_when_they_are_dropped() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static WIPED: AtomicUsize = AtomicUsize::new(0);
        fn wipe(value: &mut u8) {
            *value = 0;
            WIPED.fetch_add(1, Ordering::Relaxed);
        }
        let mut replies = Replies::new(wipe);
        replies.items.extend([1, 2, 3]);
        drop(replies);
        assert_eq!(WIPED.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn a_dump_collects_its_replies_and_ends_at_done() {
        let mut datagram = reply(7, vec![WireguardAttribute::ListenPort(1)]);
        datagram.extend(reply(7, vec![WireguardAttribute::ListenPort(2)]));
        let (outcome, replies, _) = read(&datagram, Answer::Dump);
        assert!(matches!(outcome, Ok(false)), "{outcome:?}");
        assert_eq!(replies.len(), 2);
        let (outcome, _, _) = read(&done(7, 0), Answer::Dump);
        assert!(matches!(outcome, Ok(true)), "{outcome:?}");
    }

    #[test]
    fn replies_to_another_request_are_skipped() {
        let mut datagram = reply(6, vec![WireguardAttribute::ListenPort(1)]);
        datagram.extend(ack(6, -22));
        datagram.extend(ack(7, 0));
        let (outcome, replies, _) = read(&datagram, Answer::Ack);
        assert!(matches!(outcome, Ok(true)), "{outcome:?}");
        assert_eq!(replies.len(), 0);
    }

    #[test]
    fn a_reply_to_an_earlier_request_is_skipped_before_it_is_parsed() {
        // A message of sequence 6 whose one attribute claims more bytes than it has: parsed, it would fail
        // this request; it answers an earlier one and is skipped unread.
        let mut stale = reply(6, vec![WireguardAttribute::ListenPort(1)]);
        let attribute = HEADER_LEN + 4;
        stale[attribute] = 0xF0;
        let mut datagram = stale.clone();
        datagram.extend(ack(7, 0));
        let (outcome, replies, _) = read(&datagram, Answer::Ack);
        assert!(matches!(outcome, Ok(true)), "{outcome:?}");
        assert_eq!(replies.len(), 0);
        // The same message with this request's number is refused.
        stale[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        let (outcome, _, _) = read(&stale, Answer::Dump);
        assert!(matches!(outcome, Err(KernelError::Decode { .. })), "{outcome:?}");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn the_socket_asks_the_kernel_not_to_echo_a_refused_request() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut genl = Genl::open().unwrap();
                // Without `NETLINK_CAP_ACK` an error carries the refused request, keys and all.
                assert!(genl.socket.socket_mut().get_cap_ack().unwrap());
            });
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_message_is_wiped_when_its_request_fails_before_it_is_sent() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // A socket of the socket-diagnostics protocol, which refuses the controller's message type
                // with `EINVAL` and changes nothing: the family is never known, so the request never leaves.
                let mut socket = TokioSocket::new(netlink_sys::protocols::NETLINK_SOCK_DIAG).unwrap();
                socket.socket_mut().bind_auto().unwrap();
                socket.socket_mut().connect(&SocketAddr::new(0, 0)).unwrap();
                let mut genl = Genl {
                    socket,
                    family: None,
                    sequence: 0,
                };
                let secret = hopak_trust::WgSecretKey::from_bytes(&[0x7B; 32]);
                let mut message = message::set_device("hpk0", &secret, 51821);
                let outcome = genl.set(Request::SetDevice, &mut message).await;
                assert!(
                    matches!(
                        outcome,
                        Err(KernelError::Refused {
                            request: Request::ResolveFamily,
                            ..
                        })
                    ),
                    "{outcome:?}"
                );
                assert!(
                    !message
                        .attributes
                        .contains(&WireguardAttribute::PrivateKey([0x7B; 32])),
                    "the private key is still in the message"
                );
            });
    }

    #[test]
    fn a_refusal_carries_the_errno() {
        for datagram in [ack(7, -19), done(7, -19)] {
            let (outcome, _, _) = read(&datagram, Answer::Dump);
            let Err(KernelError::Refused { source, .. }) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(source.raw_os_error(), Some(19));
        }
    }

    #[test]
    fn an_interrupted_dump_is_marked() {
        let mut datagram = reply(7, vec![]);
        datagram[6] |= u8::try_from(NLM_F_DUMP_INTR).unwrap();
        let (_, _, interrupted) = read(&datagram, Answer::Dump);
        assert!(interrupted);
    }

    #[test]
    fn a_datagram_whose_lengths_do_not_fit_is_refused_without_a_panic() {
        let whole = reply(7, vec![WireguardAttribute::IfName("hpk0".into())]);
        for cut in 0..whole.len() {
            let mut damaged = whole.clone();
            damaged.truncate(cut.max(1));
            let (outcome, _, _) = read(&damaged, Answer::Dump);
            assert!(outcome.is_err(), "cut at {cut}: {outcome:?}");
        }
        let mut lying = whole;
        lying[0] = 8;
        let _err = read(&lying, Answer::Dump).0.unwrap_err();
    }

    #[test]
    fn a_request_longer_than_the_limit_is_refused_before_it_is_sent() {
        let peers = (0..2000_u32)
            .map(|n| {
                netlink_packet_wireguard::WireguardPeer(vec![
                    netlink_packet_wireguard::WireguardPeerAttribute::PublicKey([0; 32]),
                    netlink_packet_wireguard::WireguardPeerAttribute::RxBytes(u64::from(n)),
                ])
            })
            .collect();
        let mut message = NetlinkMessage::from(GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::SetDevice,
            attributes: vec![WireguardAttribute::Peers(peers)],
        }));
        message.finalize();
        let outcome = encode(Request::UpdatePeer, &message);
        assert!(matches!(outcome, Err(KernelError::TooLarge { len, .. }) if len > MAX_REQUEST_LEN));
    }
}
