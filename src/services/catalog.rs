//! A reviewed, build-time application catalog. Only non-secret choices from
//! these manifests can be persisted. No submitted value becomes program text.
//! The installation service delivers a digest-bound recipe to QGA on stdin.
mod containers;
mod packages;
mod panels;
mod webapps;

use std::{collections::BTreeMap, sync::OnceLock};

use serde::Serialize;

use crate::error::{AppError, AppResult};

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Field {
    pub name: &'static str,
    pub label: &'static str,
    pub default: &'static str,
    pub options: &'static [&'static str],
    pub help: &'static str,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Manifest {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub version: &'static str,
    pub license: &'static str,
    pub source: &'static str,
    pub access: &'static str,
    /// Human-readable preconditions or an explanation of manual setup.
    pub status: &'static str,
    pub min_vcpus: u32,
    pub min_memory_mib: u64,
    pub min_disk_gib: u64,
    pub ports: &'static [&'static str],
    pub oses: &'static [&'static str],
    pub fields: &'static [Field],
    pub installable: bool,
    pub control_panel: bool,
    pub retry_safe: bool,
}

pub fn manifests() -> &'static [Manifest] {
    static CATALOG: OnceLock<Vec<Manifest>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        [
            packages::ENTRIES,
            containers::ENTRIES,
            webapps::ENTRIES,
            panels::ENTRIES,
        ]
        .concat()
    })
}

pub fn manifest(id: &str) -> Option<&'static Manifest> {
    manifests().iter().find(|app| app.id == id)
}

/// Select only literal, reviewed instructions. Even valid request strings
/// choose branches here and are never interpolated into the resulting script.
pub fn recipe(id: &str, options: &BTreeMap<String, String>) -> AppResult<String> {
    let app = manifest(id)
        .filter(|item| item.installable)
        .ok_or_else(|| AppError::Validation("no automatic installer for this application".into()))?;
    for (name, value) in options {
        if !app
            .fields
            .iter()
            .any(|field| field.name == name && field.options.contains(&value.as_str()))
        {
            return Err(AppError::Validation(
                "unknown application setting or choice".into(),
            ));
        }
    }
    let body = packages::script(id, options)
        .or_else(|| containers::script(id))
        .or_else(|| webapps::script(id))
        .or_else(|| panels::script(id))
        .ok_or_else(|| AppError::Internal("catalog entry has no installer".into()))?;
    let mut program = String::from(include_str!("catalog/preflight.sh"));
    if app.control_panel {
        program.push_str(include_str!("catalog/panel-check.sh"));
    }
    if body.contains("docker_install") {
        program.push_str(include_str!("catalog/docker.sh"));
    }
    if options.get("startup").is_some_and(|s| s == "Enable at boot") {
        program.push_str("\nstart_on_boot=1\n");
    }
    program.push('\n');
    program.push_str(body);
    program.push('\n');
    Ok(program.replace("\r\n", "\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn entries_are_complete_unique_and_only_automatic_entries_have_recipes() {
        let mut ids = HashSet::new();
        for app in manifests() {
            assert!(ids.insert(app.id), "duplicate application {}", app.id);
            assert!(app
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
            assert!(app.source.starts_with("https://"), "{}", app.id);
            for text in [
                app.name,
                app.version,
                app.description,
                app.category,
                app.status,
                app.license,
            ] {
                assert!(!text.trim().is_empty(), "missing metadata for {}", app.id);
            }
            let generated = recipe(app.id, &BTreeMap::new());
            assert_eq!(generated.is_ok(), app.installable, "{}", app.id);
            if !app.installable {
                assert!(!app.retry_safe);
                continue;
            }
            let script = generated.unwrap();
            assert!(app.min_vcpus > 0 && app.min_memory_mib > 0 && app.min_disk_gib > 0);
            assert!(!app.access.is_empty() && !app.oses.is_empty());
            assert!(script.contains("dpkg --print-architecture") && script.contains("exit 65"));
            assert!(!script.contains('\r') && !script.contains('\0'));
            assert!(!script.contains("| bash") && !script.contains("| sh\n") && !script.contains(":latest"));
            assert!(!script.contains("--allow-unauthenticated"));
            assert_eq!(script.contains("/usr/local/cpanel"), app.control_panel);
            assert!(script.len() < 512 * 1024);
            for field in app.fields {
                assert!(field.options.contains(&field.default));
                let default = BTreeMap::from([(field.name.to_owned(), field.default.to_owned())]);
                assert_eq!(recipe(app.id, &default).unwrap(), script);
                for choice in field.options {
                    let selected = BTreeMap::from([(field.name.to_owned(), choice.to_string())]);
                    assert_eq!(
                        recipe(app.id, &selected).unwrap() == script,
                        *choice == field.default
                    );
                }
            }
        }
        for id in [
            "docker",
            "docker-compose",
            "nginx",
            "apache",
            "php",
            "mysql",
            "mariadb",
            "postgresql",
            "redis",
        ] {
            assert!(ids.contains(id));
        }
    }

    #[test]
    fn rejects_unknown_or_sensitive_input_without_echoing_it() {
        for (name, value) in [
            ("password", "sensitive"),
            ("startup", "sensitive\nid"),
            ("__proto__", "sensitive"),
        ] {
            let options = BTreeMap::from([(name.to_owned(), value.to_owned())]);
            for item in manifests() {
                let error = recipe(item.id, &options).unwrap_err();
                assert!(!error.to_string().contains("sensitive"));
            }
        }
        assert!(recipe("nginx\nid", &BTreeMap::new()).is_err());
    }

    #[test]
    fn package_guards_do_not_allow_removals_or_remote_docker() {
        let nginx = recipe("nginx", &BTreeMap::new()).unwrap();
        assert!(nginx.contains("exclude_package apache2\ninstall_packages nginx"));
        assert!(nginx.contains("--no-remove") && !nginx.contains("download.docker.com"));
        let docker = recipe("docker", &BTreeMap::new()).unwrap();
        assert!(docker.contains("sha256sum -c -"));
        assert!(docker.contains("Signed-By: $key"));
        assert!(docker.contains("unix:///var/run/docker.sock"));
        assert!(docker.contains("ge 28.0.0"));
        let mysql = recipe("mysql", &BTreeMap::new()).unwrap();
        assert!(mysql.contains("test \"$ID\" = ubuntu\nexclude_package mariadb-server"));
    }

    #[test]
    #[cfg(unix)]
    fn generated_guest_scripts_parse_as_posix_shell() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        for item in manifests().iter().filter(|app| app.installable) {
            // Parse only the bundled, static recipes. Never run the commands.
            let mut shell = Command::new("/bin/sh")
                .arg("-n")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let script = recipe(item.id, &BTreeMap::new()).unwrap();
            shell.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            assert!(shell.wait().unwrap().success(), "syntax error in {}", item.id);
        }
    }
}
