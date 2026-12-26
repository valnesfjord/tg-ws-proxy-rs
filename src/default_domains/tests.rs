use super::*;

#[test]
fn fallback_domains_are_all_decodable() {
    let domains = fallback_domains();
    assert_eq!(domains.len(), 20);
    assert_eq!(domains.len(), FALLBACK_ENCODED.len());
    assert!(domains.iter().all(|domain| domain.ends_with(".co.uk")));
    assert!(domains.contains(&"nothingthere.co.uk".to_owned()));
}
