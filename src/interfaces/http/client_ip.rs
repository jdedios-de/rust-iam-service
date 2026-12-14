use rocket_client_addr::{ClientIpConfig, IpCidr};

pub fn build_client_ip_config(
    trusted_proxy_cidrs: &[String],
) -> Result<ClientIpConfig, Box<dyn std::error::Error>> {
    if trusted_proxy_cidrs.is_empty() {
        return Ok(ClientIpConfig::builder().trust_no_proxy());
    }

    let mut builder = ClientIpConfig::builder().trusted_proxies();

    for cidr in trusted_proxy_cidrs {
        let parsed: IpCidr = cidr
            .parse()
            .map_err(|e| format!("Invalid trusted proxy CIDR '{cidr}': {e}"))?;

        builder = builder.proxy(parsed);
    }

    Ok(builder.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket_client_addr::HeaderMap;
    use std::net::IpAddr;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn untrusted_peer_cannot_spoof_forwarded_ip() {
        let config = build_client_ip_config(&["172.30.0.2/32".to_string()]).unwrap();

        let mut headers = HeaderMap::new();
        headers.add_raw("x-forwarded-for", "203.0.113.50");

        let resolved = config.resolve_client_ip(&headers, ip("198.51.100.10"));

        assert_eq!(resolved.ip(), ip("198.51.100.10"));
    }

    #[test]
    fn trusted_proxy_can_forward_client_ip() {
        let config = build_client_ip_config(&["172.30.0.2/32".to_string()]).unwrap();

        let mut headers = HeaderMap::new();
        headers.add_raw("x-forwarded-for", "203.0.113.50");

        let resolved = config.resolve_client_ip(&headers, ip("172.30.0.2"));

        assert_eq!(resolved.ip(), ip("203.0.113.50"));
    }

    #[test]
    fn empty_configuration_ignores_forwarded_headers() {
        let config = build_client_ip_config(&[]).unwrap();

        let mut headers = HeaderMap::new();
        headers.add_raw("x-forwarded-for", "203.0.113.50");

        let resolved = config.resolve_client_ip(&headers, ip("198.51.100.10"));

        assert_eq!(resolved.ip(), ip("198.51.100.10"));
    }
}
