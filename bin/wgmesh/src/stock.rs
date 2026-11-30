//! The configuration of a stock WireGuard app spoke (DESIGN.md section 9.1), as text and as a terminal QR
//! code. The text holds the spoke's private key and its preshared key, so it lives in buffers that wipe
//! themselves and is printed once.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use wgmesh_proto::{AddressPlan, Endpoint, WgPublicKey, write_wg_key};
use wgmesh_trust::{Psk, WgSecretKey};
use zeroize::Zeroizing;

/// The keepalive the stock app sends, so that the spoke's NAT mapping and the gateway's path to it survive
/// (DESIGN.md section 5.7).
pub const KEEPALIVE_S: u16 = 25;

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
    /// The gateway key of `wgm-gw0`, from the gateway's node record.
    pub gateway_key: WgPublicKey,
    /// The spoke's preshared key.
    pub psk: &'a Psk,
    /// Where the app sends its handshakes: the gateway member's `spoke_endpoint`, or its LAN address.
    pub endpoint: &'a Endpoint,
    /// The mesh's two prefixes, the only ones routed into the tunnel.
    pub plan: AddressPlan,
}

/// The configuration text, in the form of DESIGN.md section 9.1.
pub fn render(config: &StockConfig<'_>) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(512));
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
    // Writing to a `String` cannot fail.
    let _ = writeln!(text, "Address = {}/32, {}/128", config.v4, config.v6);
    let _ = writeln!(text, "MTU = {}", config.mtu);
    text.push_str("\n[Peer]\n");
    let _ = writeln!(text, "PublicKey = {}", config.gateway_key);
    text.push_str("PresharedKey = ");
    text.push_str(&key(config.psk.expose_bytes()));
    text.push('\n');
    let _ = writeln!(text, "Endpoint = {}", config.endpoint);
    let _ = writeln!(
        text,
        "AllowedIPs = {}, {}",
        config.plan.mesh4(),
        config.plan.ula().app_prefix()
    );
    let _ = writeln!(text, "PersistentKeepalive = {KEEPALIVE_S}");
    text
}

/// The text as a QR code for a terminal, two modules per character, light on dark, with its quiet zone.
pub fn qr(text: &str) -> anyhow::Result<Zeroizing<String>> {
    let code = QrCode::new(text.as_bytes())?;
    let image = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(Zeroizing::new(image))
}

#[cfg(test)]
mod tests {
    use wgmesh_proto::{Mesh4, MeshId, NodeId};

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
            psk: &psk,
            endpoint: &endpoint,
            plan: plan(),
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

    #[test]
    fn the_qr_code_is_a_block_of_lines_of_one_width() {
        let image = qr("[Interface]\nAddress = 100.80.7.20/32\n").unwrap();
        let widths: Vec<usize> = image.lines().map(|line| line.chars().count()).collect();
        assert!(widths.len() > 10, "{widths:?}");
        assert!(widths.iter().all(|width| *width == widths[0]), "{widths:?}");
    }
}
