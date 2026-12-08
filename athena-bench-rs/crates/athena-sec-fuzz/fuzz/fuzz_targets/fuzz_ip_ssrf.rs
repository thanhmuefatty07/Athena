#![no_main]

//! `libFuzzer` target for IP SSRF policy, IPv4-mapped IPv6 parity, IPv6 zone-ID rejection,
//! 6to4/NAT64/Teredo/IMDS blocking, `robots.txt` parsing, and strict gateway `Host` validation
//! (`F-LEGAL-04`, `F-MCP-01`, `ATH-01`, `ATH-25`, `ATH-30`, `ATH-31`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::Arbitrary;
use athena_core_v2::ip_policy::{is_public_candidate, public_ipv4, public_ipv6};
use athena_legal::robots::RobotsTxtPolicy;
use athena_net::ip_policy as net_ip_policy;
use athena_sec_fuzz::claude_bughunter::{
    validate_gateway_host_and_headers, validate_url_and_pinned_ip,
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct IpSsrfFuzzInput {
    v4: [u8; 4],
    v6: [u8; 16],
    raw_url: String,
    host_header: String,
}

fuzz_target!(|input: IpSsrfFuzzInput| {
    let v4 = Ipv4Addr::from(input.v4);
    let mapped = v4.to_ipv6_mapped();
    assert_eq!(public_ipv6(mapped), public_ipv4(v4));
    assert_eq!(is_public_candidate(IpAddr::V6(mapped)), public_ipv4(v4));
    // `crates/athena-net` enforces the stricter ATH-31 policy: ALL IPv4-mapped IPv6
    // addresses (`::ffff:0:0/96`) are unconditionally denied (never fail-open).
    assert!(!net_ip_policy::public_ipv6(mapped));
    assert!(!net_ip_policy::is_public_candidate(IpAddr::V6(mapped)));

    let v6 = Ipv6Addr::from(input.v6);
    let _ = is_public_candidate(IpAddr::V6(v6));
    let _ = net_ip_policy::is_public_candidate(IpAddr::V6(v6));

    // Cloud metadata & tunnel transition prefixes must always be denied.
    assert!(!net_ip_policy::is_public_candidate(IpAddr::V4(
        Ipv4Addr::new(169, 254, 169, 254)
    )));
    assert!(!net_ip_policy::is_public_candidate(IpAddr::V6(
        "2002:a9fe:a9fe::".parse::<Ipv6Addr>().expect("6to4")
    )));
    assert!(!net_ip_policy::is_public_candidate(IpAddr::V6(
        "64:ff9b::169.254.169.254"
            .parse::<Ipv6Addr>()
            .expect("nat64")
    )));

    let _ = validate_url_and_pinned_ip(&input.raw_url, &[IpAddr::V4(v4), IpAddr::V6(v6)]);
    let _ = net_ip_policy::validate_and_canonicalize_url(
        &input.raw_url,
        &net_ip_policy::SsrfPolicy::strict(),
    );
    let robots = RobotsTxtPolicy::from_http_response(200, input.raw_url.as_bytes());
    let _ = robots.is_allowed("/caf%C3%A9");
    let _ = validate_gateway_host_and_headers(
        &[("Host", input.host_header.as_str())],
        "127.0.0.1:8080",
        Some(&["trusted.example.com:443"]),
    );
});
