//! The public part of a spoke configuration, as JSON for Swift (DESIGN.md section 11.2).
//!
//! Swift needs the addresses, the routes, the resolvers and the MTU for `NEPacketTunnelNetworkSettings`, and
//! the endpoint's host and port to resolve it, before it can find the utun descriptor and start the engine.
//! Handing it this summary keeps one parser, in Rust. The summary holds no secret: it says whether the keys
//! are present and gives the spoke's public key, never a private or preshared key or anything derived from
//! the preshared key.
//!
//! ```json
//! {"addresses":[{"address":"100.80.7.20","prefix":32},{"address":"fdf8:261a:56bb::14","prefix":128}],
//!  "dns":["198.51.100.53"],
//!  "mtu":1280,
//!  "allowed_ips":[{"address":"100.80.7.0","prefix":24},{"address":"fdf8:261a:56bb::","prefix":64},
//!                 {"address":"0.0.0.0","prefix":0},{"address":"::","prefix":0}],
//!  "full_tunnel":true,
//!  "endpoint":{"host":"home.example.net","port":51820,"is_ip":false},
//!  "peer_public_key":"AAEC…Hh8=","persistent_keepalive":25,
//!  "has_private_key":true,"has_preshared_key":true,"public_key":"…"}
//! ```
//!
//! Every key is always present. `dns` lists the IPv4 resolvers of a full tunnel and is `[]` for a
//! mesh-only text; `full_tunnel` is true exactly when `allowed_ips` holds `0.0.0.0/0` and `::/0`, and then
//! `dns` is not empty and `addresses` holds an IPv4 and an IPv6 address (DESIGN.md section 9.1, row 138).
//! Swift sets the default routes, the resolvers and the endpoint as an excluded route from these.
//! `endpoint` is null when the text has none; an IPv6 host is given without brackets. `public_key` is null
//! when the text has no private key. iOS ignores IPv6 prefixes longer than /120 in the interface settings
//! (WireGuardKit clamps them); that clamp is Swift's to apply.

use gotatun::x25519;
use serde_json::{Value, json};

use crate::config::{self, Cidr, ConfigError, Host, PublicKey, SpokeConfig};

fn cidrs(list: &[Cidr]) -> Value {
    list.iter()
        .map(|cidr| json!({"address": cidr.addr().to_string(), "prefix": cidr.prefix()}))
        .collect()
}

/// The spoke's own public key, derived from its private key.
pub fn public_key_of(config: &SpokeConfig) -> Option<PublicKey> {
    let secret = x25519::StaticSecret::from(*config.private_key()?.expose());
    Some(PublicKey::from_bytes(x25519::PublicKey::from(&secret).to_bytes()))
}

/// The summary of a parsed configuration.
pub fn to_json(config: &SpokeConfig) -> Value {
    let endpoint = config.endpoint().map(|endpoint| {
        json!({
            "host": endpoint.host().to_string(),
            "port": endpoint.port(),
            "is_ip": matches!(endpoint.host(), Host::Ip(_)),
        })
    });
    json!({
        "addresses": cidrs(config.addresses()),
        "dns": config.dns().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "mtu": config.mtu(),
        "allowed_ips": cidrs(config.allowed_ips()),
        "full_tunnel": config.full_tunnel(),
        "endpoint": endpoint,
        "peer_public_key": config.peer_public_key().to_string(),
        "persistent_keepalive": config.persistent_keepalive(),
        "has_private_key": config.private_key().is_some(),
        "has_preshared_key": config.preshared_key().is_some(),
        "public_key": public_key_of(config).map(|key| key.to_string()),
    })
}

/// Parses `text` and returns its summary as a JSON string.
pub fn summary(text: &str) -> Result<String, ConfigError> {
    Ok(to_json(&config::parse(text)?).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_of_the_stock_text_has_no_secret() {
        let text = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = [2001:db8::7]:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64
PersistentKeepalive = 25
";
        let json = summary(text).unwrap();
        assert!(
            !json.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            "{json}"
        );
        assert!(!json.contains("/////"), "{json}");
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["mtu"], 1280);
        assert_eq!(
            value["addresses"][0],
            json!({"address": "100.80.7.20", "prefix": 32})
        );
        assert_eq!(
            value["addresses"][1],
            json!({"address": "fdf8:261a:56bb::14", "prefix": 128})
        );
        assert_eq!(
            value["allowed_ips"][1],
            json!({"address": "fdf8:261a:56bb::", "prefix": 64})
        );
        assert_eq!(
            value["endpoint"],
            json!({"host": "2001:db8::7", "port": 51820, "is_ip": true})
        );
        assert_eq!(
            value["peer_public_key"],
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        );
        assert_eq!(value["persistent_keepalive"], 25);
        assert_eq!(value["has_private_key"], true);
        assert_eq!(value["has_preshared_key"], true);
        // X25519 of the all-zero scalar (clamped) is a fixed, well-known point.
        assert_eq!(
            value["public_key"],
            "L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q="
        );
    }

    #[test]
    fn the_summary_says_whether_the_text_is_a_full_tunnel_and_lists_its_resolvers() {
        let exit = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 100.80.7.20/32, fdf8:261a:56bb::14/128
DNS = 198.51.100.53, 203.0.113.53
MTU = 1280

[Peer]
PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
PresharedKey = //////////////////////////////////////////8=
Endpoint = home.example.net:51820
AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";
        let value: Value = serde_json::from_str(&summary(exit).unwrap()).unwrap();
        assert_eq!(value["full_tunnel"], true);
        assert_eq!(value["dns"], json!(["198.51.100.53", "203.0.113.53"]));
        assert_eq!(
            value["allowed_ips"],
            json!([
                {"address": "100.80.7.0", "prefix": 24},
                {"address": "fdf8:261a:56bb::", "prefix": 64},
                {"address": "0.0.0.0", "prefix": 0},
                {"address": "::", "prefix": 0},
            ])
        );
        // A mesh-only text has both keys too, so that Swift can decode them as required.
        let mesh = exit
            .replace("DNS = 198.51.100.53, 203.0.113.53\n", "")
            .replace(", 0.0.0.0/0, ::/0", "");
        let value: Value = serde_json::from_str(&summary(&mesh).unwrap()).unwrap();
        assert_eq!(value["full_tunnel"], false);
        assert_eq!(value["dns"], json!([]));
        assert_eq!(value["allowed_ips"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn without_a_private_key_there_is_no_public_key() {
        let text = "[Interface]\nAddress = 100.80.7.20/32\n[Peer]\n\
                    PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n";
        let value: Value = serde_json::from_str(&summary(text).unwrap()).unwrap();
        assert_eq!(value["has_private_key"], false);
        assert_eq!(value["public_key"], Value::Null);
        assert_eq!(value["endpoint"], Value::Null);
        assert_eq!(value["persistent_keepalive"], Value::Null);
    }
}
