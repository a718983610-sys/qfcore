//! Config wizard + first-run guide (takeover 2026-12-15).
use qfcore_protocol::product::{
    run_first_run, FirstRunInput, UnprovisionedAccountAuthority, UnprovisionedRegistrar,
    WizardAnswers,
};
use std::path::PathBuf;

fn answers() -> WizardAnswers {
    WizardAnswers {
        server: "127.0.0.1:8443".into(),
        account_id: "acct-1".into(),
        device_name: "probe".into(),
        fps: 30,
        allow_read: vec![PathBuf::from("/tmp")],
        allow_write: vec![],
        server_cert_der: None,
    }
}

#[test]
fn wizard_validates_and_never_enables_dev_switches() {
    let o = answers().into_overrides().unwrap();
    assert_eq!(o.test_keys, Some(false));
    assert_eq!(o.mock, Some(false));
    for bad in [
        WizardAnswers {
            server: "".into(),
            ..answers()
        },
        WizardAnswers {
            server: "not-an-addr".into(),
            ..answers()
        },
        WizardAnswers {
            device_name: " ".into(),
            ..answers()
        },
        WizardAnswers {
            fps: 0,
            ..answers()
        },
        WizardAnswers {
            fps: 241,
            ..answers()
        },
        WizardAnswers {
            allow_read: vec![PathBuf::from("relative")],
            ..answers()
        },
    ] {
        assert!(bad.into_overrides().is_err());
    }
}

#[test]
fn first_run_idempotent_and_corrupt_config_untouched() {
    let dir = std::env::temp_dir().join(format!("qfcore-firstrun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let registrar = UnprovisionedRegistrar;
    let authority = UnprovisionedAccountAuthority;
    let input = |overrides| FirstRunInput {
        overrides,
        dev_gate: Err("release".into()),
        registrar: &registrar,
        authority: &authority,
    };
    let first = run_first_run(&dir, &input(answers().into_overrides().unwrap())).unwrap();
    assert!(first.created_config);
    // Honest: registration/authority warn, never claimed ready for production.
    assert!(first.summary().contains("P0-01 still open"));
    let second = run_first_run(&dir, &input(answers().into_overrides().unwrap())).unwrap();
    assert!(!second.created_config);
    assert_eq!(
        first.device_id, second.device_id,
        "identity stable across runs"
    );

    // Corrupt config: refused, file byte-identical afterwards.
    let cfg = dir.join("qfcore.conf");
    std::fs::write(&cfg, "fps = banana\n").unwrap();
    assert!(run_first_run(&dir, &input(answers().into_overrides().unwrap())).is_err());
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "fps = banana\n");
    let _ = std::fs::remove_dir_all(&dir);
}
