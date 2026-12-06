//! Safe JSON configuration and network-path parsing for `hopak-ffi`.
//!
//! All untrusted JSON crossing the C ABI is validated with strict bounds here, and any secret hex fields
//! are decoded directly into `zeroize::Zeroizing` buffers so secrets are wiped before returning.

use std::net::{IpAddr, SocketAddr};

use hopak_core::Seed;
use hopak_core::path::{LocalAddr, LocalNet, SiteKey};
use hopak_engine::{DEFAULT_WG_PORT, EngineConfig, MemberKeys};
use hopak_proto::{MeshId, NodeId, SigPublicKey, WallTime};
use hopak_trust::{Anchor, IdentitySecretKey, WgSecretKey};
use zeroize::{Zeroize, Zeroizing};

use crate::code::HpkCode;

/// Maximum accepted `config_json` length in bytes (64 KiB, DESIGN.md section 11.2).
pub(crate) const MAX_CONFIG_JSON_LEN: usize = 64 * 1024;
/// Maximum accepted `path_json` length in bytes (16 KiB).
pub(crate) const MAX_PATH_JSON_LEN: usize = 16 * 1024;
/// Maximum number of local interface addresses accepted in `path_json`.
const MAX_PATH_ADDRS: usize = 32;
/// Maximum number of default gateways accepted in `path_json`.
const MAX_PATH_GATEWAYS: usize = 16;

/// Parsed creation mode from `config_json`.
pub(crate) enum CreateMode {
    /// Bootstrap enrolment from a join token string (wiped on drop).
    JoinToken(Zeroizing<String>),
    /// Direct authority-anchored member configuration.
    Anchored {
        mesh_id: MeshId,
        node_id: NodeId,
        anchor: Anchor,
    },
}

/// Validated member creation configuration produced from untrusted JSON.
pub(crate) struct MemberConfig {
    pub(crate) mode: CreateMode,
    pub(crate) engine: EngineConfig,
    pub(crate) keys: MemberKeys,
    pub(crate) seed: Seed,
    pub(crate) wall_time: WallTime,
}

/// Guard wrapping a parsed `serde_json::Value` that wipes every owned `String` inside the JSON tree on
/// drop (both on `Ok` and on `Err` paths) so secret config fields (`join_token`, `identity_key_hex`,
/// `wg_key_hex`, `seed_hex`) never linger in freed heap memory.
struct ZeroizingJson(serde_json::Value);

impl ZeroizingJson {
    fn wipe_value(val: &mut serde_json::Value) {
        match val {
            serde_json::Value::String(s) => s.zeroize(),
            serde_json::Value::Array(items) => {
                for item in items {
                    Self::wipe_value(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (_, item) in map.iter_mut() {
                    Self::wipe_value(item);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
        }
    }
}

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        Self::wipe_value(&mut self.0);
    }
}

/// Parses and validates `config_json` into a [`MemberConfig`].
pub(crate) fn parse_member_config(raw: &str) -> Result<MemberConfig, HpkCode> {
    let val = ZeroizingJson(serde_json::from_str(raw).map_err(|_err| HpkCode::InvalidConfig)?);
    let obj = val.0.as_object().ok_or(HpkCode::InvalidConfig)?;

    let wg_port = match obj.get("wg_port") {
        None => DEFAULT_WG_PORT,
        Some(v) => {
            let n = v.as_u64().ok_or(HpkCode::InvalidConfig)?;
            let port = u16::try_from(n).map_err(|_err| HpkCode::InvalidConfig)?;
            if port == 0 {
                return Err(HpkCode::InvalidConfig);
            }
            port
        }
    };
    let mobile = match obj.get("mobile") {
        None => true,
        Some(v) => v.as_bool().ok_or(HpkCode::InvalidConfig)?,
    };
    #[cfg(any(test, feature = "deterministic-test-hooks"))]
    let wall_time = match obj.get("wall_time_s") {
        Some(v) => WallTime::from(v.as_u64().ok_or(HpkCode::InvalidConfig)?),
        None => current_wall_time(),
    };
    #[cfg(not(any(test, feature = "deterministic-test-hooks")))]
    let wall_time = {
        if obj.contains_key("wall_time_s") {
            return Err(HpkCode::InvalidConfig);
        }
        current_wall_time()
    };
    let start_epoch = u64::from(wall_time).max(1);

    #[cfg(any(test, feature = "deterministic-test-hooks"))]
    let seed_bytes = match obj.get("seed_hex") {
        Some(v) => decode_hex_32(v.as_str().ok_or(HpkCode::InvalidConfig)?)?,
        None => random_bytes_32()?,
    };
    #[cfg(not(any(test, feature = "deterministic-test-hooks")))]
    let seed_bytes = {
        if obj.contains_key("seed_hex") {
            return Err(HpkCode::InvalidConfig);
        }
        random_bytes_32()?
    };
    let seed = Seed::from_bytes(*seed_bytes);

    let id_bytes = match obj.get("identity_key_hex") {
        Some(v) => decode_hex_32(v.as_str().ok_or(HpkCode::InvalidConfig)?)?,
        None => random_bytes_32()?,
    };
    let wg_bytes = match obj.get("wg_key_hex") {
        Some(v) => decode_hex_32(v.as_str().ok_or(HpkCode::InvalidConfig)?)?,
        None => random_bytes_32()?,
    };
    let keys = MemberKeys::new(
        IdentitySecretKey::from_bytes(&id_bytes),
        WgSecretKey::from_bytes(&wg_bytes),
    );

    let mode = if let Some(tok_val) = obj.get("join_token") {
        let tok_str = tok_val.as_str().ok_or(HpkCode::InvalidConfig)?;
        CreateMode::JoinToken(Zeroizing::new(tok_str.to_owned()))
    } else {
        let mesh_hex = obj
            .get("mesh_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(HpkCode::InvalidConfig)?;
        let mesh_bytes = decode_hex_32(mesh_hex)?;
        let mesh_id = MeshId::from_bytes(*mesh_bytes);

        let node_u64 = obj
            .get("node_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or(HpkCode::InvalidConfig)?;
        let node_u16 = u16::try_from(node_u64).map_err(|_err| HpkCode::InvalidConfig)?;
        let node_id = NodeId::new(node_u16).ok_or(HpkCode::InvalidConfig)?;

        let auth_hex = obj
            .get("authority_pub")
            .and_then(serde_json::Value::as_str)
            .ok_or(HpkCode::InvalidConfig)?;
        let auth_bytes = decode_hex_vec(auth_hex, 64)?;
        let auth_key =
            SigPublicKey::try_from(auth_bytes.as_slice()).map_err(|_err| HpkCode::InvalidConfig)?;
        CreateMode::Anchored {
            mesh_id,
            node_id,
            anchor: Anchor::AuthorityKey { key: auth_key },
        }
    };

    Ok(MemberConfig {
        mode,
        engine: EngineConfig {
            wg_port,
            mobile,
            own_statics: Vec::new(),
            start_epoch,
        },
        keys,
        seed,
        wall_time,
    })
}

/// Parses an optional JSON network-path snapshot into a [`LocalNet`].
pub(crate) fn parse_local_net(raw: &str) -> Result<LocalNet, HpkCode> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|_err| HpkCode::InvalidConfig)?;
    let obj = val.as_object().ok_or(HpkCode::InvalidConfig)?;

    let mut addrs = Vec::new();
    if let Some(arr_val) = obj.get("addrs") {
        let arr = arr_val.as_array().ok_or(HpkCode::InvalidConfig)?;
        if arr.len() > MAX_PATH_ADDRS {
            return Err(HpkCode::InvalidConfig);
        }
        for item in arr {
            let text = item.as_str().ok_or(HpkCode::InvalidConfig)?;
            addrs.push(parse_local_addr(text)?);
        }
    }

    let mut gateways = Vec::new();
    if let Some(arr_val) = obj.get("gateways") {
        let arr = arr_val.as_array().ok_or(HpkCode::InvalidConfig)?;
        if arr.len() > MAX_PATH_GATEWAYS {
            return Err(HpkCode::InvalidConfig);
        }
        for item in arr {
            let text = item.as_str().ok_or(HpkCode::InvalidConfig)?;
            let ip: IpAddr = text.parse().map_err(|_err| HpkCode::InvalidConfig)?;
            gateways.push(ip);
        }
    }

    let site = match obj.get("site_key") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(SiteKey::from_bits(v.as_u64().ok_or(HpkCode::InvalidConfig)?)),
    };

    let portmapped = match obj.get("portmapped") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let text = v.as_str().ok_or(HpkCode::InvalidConfig)?;
            let ep: SocketAddr = text.parse().map_err(|_err| HpkCode::InvalidConfig)?;
            Some(ep)
        }
    };

    Ok(LocalNet {
        addrs,
        gateways,
        site,
        portmapped,
    })
}

fn parse_local_addr(text: &str) -> Result<LocalAddr, HpkCode> {
    let (ip_str, prefix_str) = text.split_once('/').ok_or(HpkCode::InvalidConfig)?;
    let addr: IpAddr = ip_str.parse().map_err(|_err| HpkCode::InvalidConfig)?;
    let prefix_len: u8 = prefix_str.parse().map_err(|_err| HpkCode::InvalidConfig)?;
    let max_len = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max_len {
        return Err(HpkCode::InvalidConfig);
    }
    Ok(LocalAddr { addr, prefix_len })
}

fn decode_hex_32(hex: &str) -> Result<Zeroizing<[u8; 32]>, HpkCode> {
    let bytes = decode_hex_vec(hex, 32)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_err| HpkCode::InvalidConfig)?;
    Ok(Zeroizing::new(arr))
}

fn decode_hex_vec(hex: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, HpkCode> {
    if !hex.len().is_multiple_of(2) {
        return Err(HpkCode::InvalidConfig);
    }
    let byte_len = hex.len() / 2;
    if byte_len == 0 || byte_len > max_bytes {
        return Err(HpkCode::InvalidConfig);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(byte_len));
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for &[hi, lo] in pairs {
        let hi_val = hex_nibble(hi).ok_or(HpkCode::InvalidConfig)?;
        let lo_val = hex_nibble(lo).ok_or(HpkCode::InvalidConfig)?;
        out.push((hi_val << 4) | lo_val);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns the current wall-clock time (or a deterministic epoch under Miri isolation).
pub(crate) fn current_wall_time() -> WallTime {
    #[cfg(not(miri))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        WallTime::from(secs)
    }
    #[cfg(miri)]
    {
        // Miri isolation forbids `clock_gettime(CLOCK_REALTIME)`; use a fixed post-2026 epoch.
        WallTime::from(1_800_000_000)
    }
}

fn random_bytes_32() -> Result<Zeroizing<[u8; 32]>, HpkCode> {
    #[cfg(not(miri))]
    {
        let mut buf = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *buf).map_err(|_err| HpkCode::Backend)?;
        Ok(buf)
    }
    #[cfg(miri)]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut buf = Zeroizing::new([0xA5_u8; 32]);
        if let Some(head) = buf.get_mut(..8) {
            head.copy_from_slice(&seq.to_le_bytes());
        }
        Ok(buf)
    }
}
