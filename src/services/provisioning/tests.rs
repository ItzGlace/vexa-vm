use super::*;

fn plan(value: Value) -> Plan {
    serde_json::from_value(value).unwrap()
}

#[test]
fn validates_compatibility_limits_and_protected_keys() {
    for invalid in [
        json!({"platform":"linux","packages":["--option"]}),
        json!({"platform":"windows","script":"exit 0","packages":["curl"]}),
        json!({"platform":"linux","user_data":{"runcmd":["override"]}}),
        json!({"platform":"linux","user_data":{"write_files":[]}}),
        json!({"platform":"linux","script":"test","variables":{"NAME=bad":"x"}}),
        json!({"platform":"linux","script":"test","variables":{"NAME":"\0"}}),
        json!({"platform":"linux","script":"test","timeout_seconds":0}),
        json!({"platform":"linux","script":"a".repeat(65537)}),
        json!({"platform":"linux","users":["root"]}),
        json!({"platform":"linux","users":["example","example"]}),
        json!({"platform":"linux","timezone":"../../bad"}),
    ] {
        assert!(plan(invalid).validate().is_err());
    }
    let ok = plan(json!({"platform":"windows","script":"exit 0","timeout_seconds":7200}));
    ok.validate().unwrap();
    assert!(LinuxSeed::new(
        Some(&Seed {
            plan: ok,
            generation: Uuid::new_v4().to_string()
        }),
        false
    )
    .is_err());
}

#[test]
fn plans_encrypt_and_are_bound_to_the_exact_vm_or_template() {
    let security = Security::new([17; 32]);
    let secret =
        plan(json!({"platform":"linux","script":"test-secret-123","variables":{"X":"test-value-123"}}));
    let envelope = secret.encrypt(&security, "vm:a:provisioning:123").unwrap();
    assert!(!envelope.contains("test-secret-123"));
    assert!(!envelope.contains("test-value-123"));
    for wrong in [
        "vm:b:provisioning:123",
        "vm:a:provisioning:321",
        "admin:a:template:123",
    ] {
        assert!(Plan::decrypt(&security, &envelope, wrong).is_err());
    }
    let original = Plan::decrypt(&security, &envelope, "vm:a:provisioning:123").unwrap();
    assert_eq!(original.script, "test-secret-123");
}

#[test]
fn seed_merges_packages_accounts_and_agent_once_without_leaking_code() {
    let plan = plan(json!({
        "platform":"linux", "packages":["nginx","qemu-guest-agent"], "users":["operator"],
        "script":"echo hidden-value", "locale":"fa-IR", "timezone":"Asia/Tehran",
        "upgrade":true, "user_data":{"resize_rootfs":true}
    }));
    plan.validate().unwrap();
    let seed = Seed {
        plan,
        generation: Uuid::new_v4().to_string(),
    };
    let linux = LinuxSeed::new(Some(&seed), true).unwrap();
    let mut data = "users:\n  - name: root\n".to_string();
    linux.after_admin(&mut data).unwrap();
    assert!(data.contains("  - name: \"operator\"\n    lock_passwd: true"));
    assert!(data.contains("packages: [\"nginx\",\"qemu-guest-agent\"]\n"));
    assert!(data.contains("package_upgrade: true\n"));
    assert!(data.contains("resize_rootfs: true\n"));
    assert_eq!(data.matches("qemu-guest-agent").count(), 1);
    linux.files(&mut data);
    linux.commands(&mut data);
    assert!(!data.contains("hidden-value"));
    assert!(data.contains("qemu-guest-agent.service"));
    assert_eq!(seed.timezone().as_deref(), Some("Asia/Tehran"));
    assert!(seed.windows(&mut data).is_err());
    let legacy = LinuxSeed::new(None, false).unwrap();
    let mut old = String::new();
    legacy.after_admin(&mut old).unwrap();
    legacy.files(&mut old);
    legacy.commands(&mut old);
    assert!(old.is_empty());
}

#[test]
fn provisioning_requires_an_administrator_session_even_with_wildcard_key() {
    let mut auth = AuthContext {
        actor_type: "api_key",
        actor_id: "user".into(),
        admin: None,
        permissions: vec!["*".into()],
        session_hash: None,
        source_ip: None,
        user_agent: None,
        request_id: None,
    };
    assert!(authorize(&auth).is_err());
    auth.actor_type = "admin";
    auth.session_hash = Some([7; 32]);
    auth.admin = Some(crate::models::Admin {
        id: "user".into(),
        username: "user".into(),
        enabled: true,
        role: AdminRole::ReadOnly,
        created_at: 0,
        updated_at: 0,
        last_login_at: None,
    });
    assert!(authorize(&auth).is_err());
    auth.admin.as_mut().unwrap().role = AdminRole::Admin;
    authorize(&auth).unwrap();
    auth.permissions.clear();
    assert!(authorize(&auth).is_err());
}

#[test]
fn creation_consumes_envelope_once_and_reinstall_retires_only_its_own_run() {
    let db = Database::open_in_memory().unwrap();
    let vm = db
        .create_vm(
            &serde_json::from_value(json!({
                "firmware":"bios","name":"first-boot-1","hostname":"first-boot-1","os_family":"linux","vcpus":2,
                "memory_mib":2048,"disk_gib":20,"mac_address":"52:54:00:00:12:44",
            }))
            .unwrap(),
        )
        .unwrap();
    db.with_connection(|conn| {
        conn.execute_batch(include_str!("../../../migrations/provisioning.sql"))?;
        conn.execute(
            "INSERT INTO vm_provisioning (vm_id,generation,platform,has_script,envelope,status)
             VALUES (?1,?2,'linux',1,'encrypted','staged')",
            params![vm.id, Uuid::new_v4().to_string()],
        )?;
        Ok(())
    })
    .unwrap();
    finish_create(&db, &vm.id, "seeded").unwrap();
    finish_create(&db, &vm.id, "create_failed").unwrap();
    db.with_connection(|conn| {
        let (status, encrypted): (String, Option<String>) = conn.query_row(
            "SELECT status, envelope FROM vm_provisioning WHERE vm_id=?1",
            [&vm.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(status, "seeded");
        assert!(encrypted.is_none());
        let count: u32 = conn.query_row("SELECT COUNT(*) FROM provisioning_events", [], |r| r.get(0))?;
        assert_eq!(count, 2);
        Ok(())
    })
    .unwrap();
    retire(&db, &vm.id).unwrap();
    db.with_connection(|conn| {
        let count: u32 = conn.query_row("SELECT COUNT(*) FROM provisioning_events", [], |r| r.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    })
    .unwrap();
    assert!(db.get_vm(&vm.id).unwrap().is_some());
}
