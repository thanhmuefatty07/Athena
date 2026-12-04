#![no_main]

//! `libFuzzer` target for IP SSRF policy, IPv4-mapped IPv6 parity, IPv6 zone-ID rejection,
//! and strict gateway `Host` authority validation (`F-LEGAL-04`, `F-MCP-01`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::Arbitrary;
use athena_core_v2::ip_policy::{is_public_candidate, public_ipv4, public_ipv6};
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

    let v6 = Ipv6Addr::from(input.v6);
    let _ = is_public_candidate(IpAddr::V6(v6));

    // GCP metadata IPv4 must always be denied.
    assert!(!is_public_candidate(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));

    let _ = validate_url_and_pinned_ip(&input.raw_url, &[IpAddr::V4(v4), IpAddr::V6(v6)]);
    let _ = validate_gateway_host_and_headers(
        &[("Host", input.host_header.as_str())],
        "127.0.0.1:8080",
        Some(&["trusted.example.com:443"]),
    );
});
