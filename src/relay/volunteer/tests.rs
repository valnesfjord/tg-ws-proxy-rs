use super::*;

#[tokio::test]
async fn byte_budget_is_shared_and_survives_restart() {
    let dir = std::env::temp_dir().join(format!("tg-ws-test-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let cfg =
        Config::try_from_cli_line("--relay-listen 0.0.0.0:4443 --relay-daily-limit 5100").unwrap();
    let budget = Budget::new(&cfg, &dir).unwrap();
    let (a, b) = tokio::join!(budget.spend(4096), budget.spend(4096));
    assert_eq!(a.unwrap() + b.unwrap(), 5100);
    assert!(!budget.available().await);
    assert!(budget.spend(1).await.is_err());
    let restarted = Budget::new(&cfg, &dir).unwrap();
    assert!(!restarted.available().await);
    fs::write(
        &restarted.file,
        serde_json::to_vec(&(now() / 86400 - 1, 5100)).unwrap(),
    )
    .unwrap();
    assert!(Budget::new(&cfg, &dir).unwrap().available().await);
    fs::remove_dir_all(dir).unwrap();
}
