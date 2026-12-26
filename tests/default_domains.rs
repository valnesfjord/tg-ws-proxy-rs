use tg_ws_proxy_rs::default_domains::{deobfuscate, fallback_domains};

#[test]
fn deobfuscate_restores_the_real_suffix_and_shift() {
    assert_eq!(deobfuscate("virkgj.com").as_deref(), Some("pclead.co.uk"));
}

#[test]
fn deobfuscate_rejects_non_encoded_domains() {
    assert!(deobfuscate("example.org").is_none());
    assert!(deobfuscate("nocomhere").is_none());
    assert!(deobfuscate("").is_none());
}

#[test]
fn bundled_domains_are_static_and_decodable() {
    let domains = fallback_domains();
    assert_eq!(domains.len(), 20);
    assert!(domains.iter().all(|domain| domain.ends_with(".co.uk")));
}
