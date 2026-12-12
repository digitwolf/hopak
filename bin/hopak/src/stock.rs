//! The configuration of a stock WireGuard app spoke (DESIGN.md section 9.1), as text and as a terminal QR
//! code. The text holds the spoke's private key and its preshared key, so it lives in buffers that wipe
//! themselves and is printed once.
//!
//! A spoke with the internet exit (decision-log row 138) gets a full tunnel: its `AllowedIPs` add
//! `0.0.0.0/0` and `::/0` after the mesh prefixes, and a `DNS` line names its [`Resolvers`]. Without the
//! exit the text is the one it always was, byte for byte.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::bail;
use hopak_core::exit_forwards_to;
use hopak_proto::{AddressPlan, Endpoint, QuicSpkiCommit, WgPublicKey, write_wg_key};
use hopak_trust::{Psk, WgSecretKey};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use zeroize::Zeroizing;

/// The keepalive the stock app sends, so that the spoke's NAT mapping and the gateway's path to it survive
/// (DESIGN.md section 5.7).
pub const KEEPALIVE_S: u16 = 25;

/// The resolvers of a device with the internet exit (DESIGN.md section 9.1, decision-log row 138): 1 to
/// [`Resolvers::MAX`] IPv4 addresses, without duplicates, each one the gateway's exit forwards to. In a
/// full tunnel every lookup goes through the gateway, which blocks private and special addresses (section
/// 8.3) and closes port 53 to devices (section 8.1), so a resolver on the home network, the hub itself or a
/// mesh address would leave the device without names; an IPv6 resolver is out of reach, since the exit
/// carries IPv4 alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolvers(Vec<Ipv4Addr>);

impl Resolvers {
    /// The most a `DNS` line names.
    pub const MAX: usize = 4;

    /// The resolvers `--dns` gave, in their order, or why the device could not use them.
    pub fn new(addresses: &[Ipv4Addr]) -> anyhow::Result<Self> {
        if addresses.is_empty() {
            bail!(
                "the internet exit needs --dns: a resolver the device asks for names, such as a public DNS \
                 service's IPv4 address, since every lookup then goes through the hub"
            );
        }
        if addresses.len() > Self::MAX {
            bail!(
                "--dns takes at most {} addresses, not {}",
                Self::MAX,
                addresses.len()
            );
        }
        let mut seen = BTreeSet::new();
        for address in addresses {
            if !seen.insert(*address) {
                bail!("--dns names {address} twice");
            }
            if !exit_forwards_to(*address) {
                bail!(
                    "--dns {address}: the hub's internet exit does not forward to private, mesh or special \
                     addresses (DESIGN.md section 8.3), so the device would have no names; give a public \
                     resolver"
                );
            }
        }
        Ok(Self(addresses.to_vec()))
    }

    /// The addresses, in the order given.
    pub fn as_slice(&self) -> &[Ipv4Addr] {
        &self.0
    }
}

impl fmt::Display for Resolvers {
    /// The value of a `DNS` line: the addresses, separated by a comma and a space.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, address) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{address}")?;
        }
        Ok(())
    }
}

/// The value of the `AllowedIPs` line: the mesh's two prefixes, and with the internet exit (`exit`) the
/// two default routes after them, so that a reader that takes the hub's address from the first IPv4 prefix
/// still finds it (DESIGN.md section 9.1).
pub fn allowed_ips(plan: AddressPlan, exit: bool) -> String {
    let mesh = format!("{}, {}", plan.mesh4(), plan.ula().app_prefix());
    if exit {
        format!("{mesh}, 0.0.0.0/0, ::/0")
    } else {
        mesh
    }
}

/// What one stock configuration is made of.
#[derive(Debug)]
pub struct StockConfig<'a> {
    /// The spoke's private key; `None` for a key made in the app, whose configuration the user completes.
    pub private_key: Option<&'a WgSecretKey>,
    /// The spoke's app IPv4 address.
    pub v4: Ipv4Addr,
    /// The spoke's app IPv6 address.
    pub v6: Ipv6Addr,
    /// The mesh MTU of the roster.
    pub mtu: u16,
    /// The gateway key of `hpk-gw0`, from the gateway's node record.
    pub gateway_key: WgPublicKey,
    /// Optional WireGuard preshared key (`Some` on local/WireGuard gateways; `None` on remote PQC QUIC
    /// X.509-only gateways where the gateway verifies `Spoke.quic_spki_commit` directly).
    pub psk: Option<&'a Psk>,
    /// Optional independent 32-byte post-quantum QUIC `ML-DSA` identity seed (`# Hopak-QuicSeed`),
    /// deriving the X.509 certificate whose SPKI commitment was signed by the authority key into the
    /// roster (`CRYPTO-01`, `CRYPTO-02`).
    pub quic_seed: Option<&'a [u8; 32]>,
    /// Optional 32-byte commitment to the gateway's `hpk-gw0` X.509 `ML-DSA` SPKI
    /// (`# Hopak-GatewaySpki`), from the gateway's signed `NodeRecord`.
    pub gateway_spki: Option<QuicSpkiCommit>,
    /// Where the app sends its handshakes: the gateway member's `spoke_endpoint`, or its LAN address.
    pub endpoint: &'a Endpoint,
    /// Optional validated LAN `host:port` embedded as `# Hopak-LanEndpoint: <HOST:PORT>` so mobile
    /// clients roam between home LAN and WAN using a single profile (`DESIGN.md` row 177).
    pub lan_endpoint: Option<&'a Endpoint>,
    /// The mesh's two prefixes, the only ones routed into the tunnel without the internet exit.
    pub plan: AddressPlan,
    /// The resolvers of a device with the internet exit, whose configuration then routes everything into
    /// the tunnel and names them in a `DNS` line; `None` for a device of the mesh alone.
    pub exit: Option<&'a Resolvers>,
}

/// The configuration text, in the form of DESIGN.md section 9.1.
pub fn render(config: &StockConfig<'_>) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(640));
    let key = |bytes: &[u8; 32]| {
        let mut line = Zeroizing::new(String::with_capacity(44));
        write_wg_key(bytes, &mut line);
        line
    };
    text.push_str("[Interface]\n");
    if let Some(private_key) = config.private_key {
        text.push_str("PrivateKey = ");
        text.push_str(&key(private_key.expose_bytes()));
        text.push('\n');
    }
    if let Some(quic_seed) = config.quic_seed {
        text.push_str("# Hopak-QuicSeed = ");
        text.push_str(&key(quic_seed));
        text.push('\n');
    }
    // Writing to a `String` cannot fail.
    let _infallible = writeln!(text, "Address = {}/32, {}/128", config.v4, config.v6);
    if let Some(resolvers) = config.exit {
        let _infallible = writeln!(text, "DNS = {resolvers}");
    }
    let _infallible = writeln!(text, "MTU = {}", config.mtu);
    text.push_str("\n[Peer]\n");
    let _infallible = writeln!(text, "PublicKey = {}", config.gateway_key);
    if let Some(psk) = config.psk {
        text.push_str("PresharedKey = ");
        text.push_str(&key(psk.expose_bytes()));
        text.push('\n');
    }
    if let Some(gateway_spki) = config.gateway_spki {
        text.push_str("# Hopak-GatewaySpki = ");
        text.push_str(&key(gateway_spki.as_bytes()));
        text.push('\n');
    }
    let _infallible = writeln!(text, "Endpoint = {}", config.endpoint);
    if let Some(lan_ep) = config.lan_endpoint {
        let _infallible = writeln!(text, "# Hopak-LanEndpoint: {lan_ep}");
    }
    let _infallible = writeln!(
        text,
        "AllowedIPs = {}",
        allowed_ips(config.plan, config.exit.is_some())
    );
    let _infallible = writeln!(text, "PersistentKeepalive = {KEEPALIVE_S}");
    text
}

/// The text as a QR code for a terminal, two modules per character, light on dark, with its quiet zone.
pub fn qr(text: &str) -> anyhow::Result<Zeroizing<String>> {
    let code = QrCode::new(text.as_bytes())?;
    Ok(render_qr_code(&code))
}

/// Renders a QR code for a terminal, falling back to low error correction for larger bundles (such as
/// mobile admin certificate bundles), with its quiet zone and wiped on drop.
pub fn qr_or_dense(text: &str) -> anyhow::Result<Zeroizing<String>> {
    let code = QrCode::new(text.as_bytes())
        .or_else(|_err| QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L))?;
    Ok(render_qr_code(&code))
}

fn render_qr_code(code: &QrCode) -> Zeroizing<String> {
    let image = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Zeroizing::new(image)
}

#[cfg(test)]
mod tests {
    use hopak_proto::{Mesh4, MeshId, NodeId};

    use super::*;

    /// The mesh of the example in DESIGN.md section 7.1, with the mesh id of the core's end-to-end test,
    /// whose ULA prefix is `fdf8:261a:56bb::/48`.
    fn plan() -> AddressPlan {
        AddressPlan::new(
            "100.80.7.0/24".parse::<Mesh4>().unwrap(),
            &MeshId::from_bytes([0x4D; 32]),
        )
    }

    #[test]
    fn the_text_has_the_shape_of_section_9_1_line_for_line() {
        let private_key = WgSecretKey::from_bytes(&[0x00; 32]);
        let psk = Psk::from_bytes(&[0xFF; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let (v4, v6) = plan().app(NodeId::new(20).unwrap()).unwrap();
        let gateway_key = WgPublicKey::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        let config = StockConfig {
            private_key: Some(&private_key),
            v4,
            v6,
            mtu: 1280,
            gateway_key,
            psk: Some(&psk),
            quic_seed: None,
            gateway_spki: None,
            endpoint: &endpoint,
            lan_endpoint: None,
            plan: plan(),
            exit: None,
        };
        // The keys' base64 is Python's base64.b64encode of the same bytes.
        let expected = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64
PersistentKeepalive = 25
";
        assert_eq!(render(&config).as_str(), expected);

        // A key made in the app: the user's own private key goes in, so the line is left out.
        let without = StockConfig {
            private_key: None,
            ..config
        };
        let text = render(&without);
        assert!(text.starts_with("[Interface]\nAddress = "), "{}", text.as_str());
        assert!(!text.contains("PrivateKey"));
    }

    /// The profile of a device with the internet exit (DESIGN.md section 9.1, decision-log row 138): the
    /// text of a device of the mesh alone with a `DNS` line after `Address`, and the default routes after
    /// the mesh prefixes, twelve lines in all.
    #[test]
    fn an_exit_device_gets_a_full_tunnel_with_its_resolvers_line_for_line() {
        let private_key = WgSecretKey::from_bytes(&[0x00; 32]);
        let psk = Psk::from_bytes(&[0xFF; 32]);
        let endpoint: Endpoint = "home.example.net:51820".parse().unwrap();
        let (v4, v6) = plan().app(NodeId::new(20).unwrap()).unwrap();
        let gateway_key = WgPublicKey::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        let one = Resolvers::new(&[Ipv4Addr::new(198, 51, 100, 53)]).unwrap();
        let config = StockConfig {
            private_key: Some(&private_key),
            v4,
            v6,
            mtu: 1280,
            gateway_key,
            psk: Some(&psk),
            quic_seed: None,
            gateway_spki: None,
            endpoint: &endpoint,
            lan_endpoint: None,
            plan: plan(),
            exit: Some(&one),
        };
        let expected = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
DNS = 198.51.100.53
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";
        assert_eq!(render(&config).as_str(), expected);
        assert_eq!(expected.lines().count(), 12);

        // Several resolvers stand in one line, in the order given.
        let two = Resolvers::new(&[Ipv4Addr::new(203, 0, 113, 53), Ipv4Addr::new(192, 0, 2, 53)]).unwrap();
        let text = render(&StockConfig {
            exit: Some(&two),
            ..config
        });
        assert!(
            text.contains("\nDNS = 203.0.113.53, 192.0.2.53\nMTU = 1280\n"),
            "{}",
            text.as_str()
        );
        // The mesh alone: no DNS line and no default route.
        let text = render(&StockConfig { exit: None, ..config });
        assert!(!text.contains("DNS") && !text.contains("/0"), "{}", text.as_str());
        assert_eq!(allowed_ips(plan(), false), "100.80.7.0/24, fdf8:261a:56bb::/64");
        assert_eq!(
            allowed_ips(plan(), true),
            "100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0"
        );
    }

    /// `--dns` (DESIGN.md section 9.1): 1 to 4 IPv4 addresses, without duplicates, none the exit blocks;
    /// the documentation ranges stand for public resolvers, as no network routes them.
    #[test]
    fn resolvers_are_one_to_four_addresses_the_exit_forwards_to() {
        let public = |last: u8| Ipv4Addr::new(198, 51, 100, last);
        for count in 1..=Resolvers::MAX {
            let given: Vec<Ipv4Addr> = (1..).map(public).take(count).collect();
            let resolvers = Resolvers::new(&given).unwrap();
            assert_eq!(resolvers.as_slice(), given.as_slice());
        }
        assert_eq!(
            Resolvers::new(&[public(2), public(1)]).unwrap().to_string(),
            "198.51.100.2, 198.51.100.1"
        );
        let refused = |given: &[Ipv4Addr]| format!("{:#}", Resolvers::new(given).unwrap_err());
        assert!(refused(&[]).contains("needs --dns"), "{}", refused(&[]));
        let five: Vec<Ipv4Addr> = (1..=5).map(public).collect();
        assert!(
            refused(&five).contains("at most 4 addresses, not 5"),
            "{}",
            refused(&five)
        );
        let twice = [public(1), public(2), public(1)];
        assert!(
            refused(&twice).contains("198.51.100.1 twice"),
            "{}",
            refused(&twice)
        );
        // The home router, a LAN host, the mesh, loopback, link-local, multicast, the broadcast address and
        // nothing at all: the exit forwards to none of them.
        for blocked in [
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 53),
            Ipv4Addr::new(172, 16, 0, 53),
            Ipv4Addr::new(100, 80, 7, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::UNSPECIFIED,
        ] {
            let text = refused(&[public(1), blocked]);
            assert!(
                text.contains(&format!(
                    "--dns {blocked}: the hub's internet exit does not forward"
                )),
                "{text}"
            );
        }
        for documentation in [
            Ipv4Addr::new(192, 0, 2, 53),
            public(53),
            Ipv4Addr::new(203, 0, 113, 53),
        ] {
            assert!(Resolvers::new(&[documentation]).is_ok(), "{documentation}");
        }
    }

    #[test]
    fn the_qr_code_is_a_block_of_lines_of_one_width() {
        let image = qr("[Interface]\nAddress = 100.80.7.20/32\n").unwrap();
        let widths: Vec<usize> = image.lines().map(|line| line.chars().count()).collect();
        assert!(widths.len() > 10, "{widths:?}");
        assert!(widths.iter().all(|width| *width == widths[0]), "{widths:?}");
    }

    #[test]
    fn remote_x509_profile_omits_preshared_key_and_emits_hopak_quic_directives() {
        let private_key = WgSecretKey::from_bytes(&[0x11; 32]);
        let quic_seed = [0x22_u8; 32];
        let gw_spki = QuicSpkiCommit::from_bytes([0x33_u8; 32]);
        let endpoint: Endpoint = "vps.example.net:51820".parse().unwrap();
        let (v4, v6) = plan().app(NodeId::new(20).unwrap()).unwrap();
        let gateway_key = WgPublicKey::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        let text = render(&StockConfig {
            private_key: Some(&private_key),
            v4,
            v6,
            mtu: 1280,
            gateway_key,
            psk: None,
            quic_seed: Some(&quic_seed),
            gateway_spki: Some(gw_spki),
            endpoint: &endpoint,
            lan_endpoint: None,
            plan: plan(),
            exit: None,
        });
        assert!(!text.contains("PresharedKey ="), "{}", text.as_str());
        assert!(text.contains("# Hopak-QuicSeed = "), "{}", text.as_str());
        assert!(text.contains("# Hopak-GatewaySpki = "), "{}", text.as_str());
        assert!(
            text.contains("Endpoint = vps.example.net:51820\n"),
            "{}",
            text.as_str()
        );
        assert!(!text.contains("# Hopak-LanEndpoint:"), "{}", text.as_str());
    }

    #[test]
    fn lan_endpoint_emits_single_profile_hopak_lan_endpoint_directive() {
        let private_key = WgSecretKey::from_bytes(&[0x11; 32]);
        let endpoint: Endpoint = "home.example.net:51822".parse().unwrap();
        let lan_ep: Endpoint = "192.0.2.10:51822".parse().unwrap();
        let (v4, v6) = plan().app(NodeId::new(20).unwrap()).unwrap();
        let gateway_key = WgPublicKey::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        let text = render(&StockConfig {
            private_key: Some(&private_key),
            v4,
            v6,
            mtu: 1280,
            gateway_key,
            psk: None,
            quic_seed: None,
            gateway_spki: None,
            endpoint: &endpoint,
            lan_endpoint: Some(&lan_ep),
            plan: plan(),
            exit: None,
        });
        assert!(
            text.contains("Endpoint = home.example.net:51822\n# Hopak-LanEndpoint: 192.0.2.10:51822\n"),
            "{}",
            text.as_str()
        );
        let _err = "not-a-host-port".parse::<Endpoint>().unwrap_err();
        let _err = "192.0.2.10:0".parse::<Endpoint>().unwrap_err();
    }
}
