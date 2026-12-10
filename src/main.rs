#![forbid(unsafe_code)]
use gc_passwordless::{assess, bounded_input, migration_status, CHECKS};
use std::{env, fs, io, process::ExitCode};

const HELP: &str = "GoreeCloud Passwordless — read-only development foundation\n\nUsage: gc-passwordless [--json] <status|doctor|capabilities|audit ssh-config|migrate --dry-run>\n       gc-passwordless --help | --version\n\nAudit and migration read an untrusted normalized sshd -T transcript from stdin.\nNo host changes, credential issuance, authentication or authorization.\n";

fn presence(path: &str) -> &'static str {
    match fs::symlink_metadata(path) {
        Ok(_) => "entry_present",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "not_observed",
        Err(_) => "unknown",
    }
}

fn run() -> Result<(), u8> {
    let mut args: Vec<String> = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| {
            eprintln!("Invalid argument encoding. See --help.");
            2
        })?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    if args == ["--version"] {
        println!(
            "gc-passwordless {} (development)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    let json = args.first().is_some_and(|a| a == "--json");
    if json {
        args.remove(0);
    }
    let parts: Vec<&str> = args.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["status"] => {
            if json {
                println!(
                    r#"{{"schema":1,"mode":"read_only","runtime":"development","authentication":"not_implemented","host_mutation":false}}"#
                );
            } else {
                println!("Development foundation | read-only | authentication not implemented");
            }
        }
        ["capabilities"] => {
            if json {
                println!(
                    r#"{{"schema":1,"implemented":["status","doctor","capabilities","audit ssh-config","migrate --dry-run"],"credential_issuance":false,"host_mutation":false}}"#
                );
            } else {
                println!(
                    "status, doctor, capabilities, audit ssh-config, migrate --dry-run (read-only)"
                );
            }
        }
        ["doctor"] => {
            let items = [
                ("ssh_client_entry", "/usr/bin/ssh"),
                ("ssh_server_entry", "/usr/sbin/sshd"),
                ("tpmrm0_entry", "/dev/tpmrm0"),
                ("pam_directory_entry", "/etc/pam.d"),
            ];
            if json {
                print!(r#"{{"schema":1,"scope":"fixed_path_metadata_only","checks":{{"#);
            }
            for (i, (name, path)) in items.iter().enumerate() {
                let state = presence(path);
                if json {
                    if i > 0 {
                        print!(",");
                    }
                    print!(r#""{name}":"{state}""#);
                } else {
                    println!("{name}: {state}");
                }
            }
            if json {
                println!("}},\"usable_or_trusted\":false}}");
            } else {
                println!(
                    "Presence is not evidence of usability, identity, trust or configuration."
                );
            }
        }
        ["audit", "ssh-config"] | ["migrate", "--dry-run"] => {
            let migration = parts[0] == "migrate";
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                eprintln!("Input rejected: expected bounded UTF-8 transcript (64 KiB maximum).");
                2
            })?;
            let assessment = assess(&input);
            let status = if migration {
                migration_status(&assessment)
            } else {
                assessment.status()
            };
            if json {
                print!(
                    r#"{{"schema":1,"source":"untrusted_stdin_transcript","status":"{status}","authorized":false,"host_mutation":false,"findings":{{"#
                );
            } else {
                println!("Assessment: {status} (untrusted transcript; no authorization)");
            }
            for (i, key) in CHECKS.iter().enumerate() {
                let label = assessment.findings[i].label();
                if json {
                    if i > 0 {
                        print!(",");
                    }
                    print!(r#""{key}":"{label}""#);
                } else {
                    println!("{key}: {label}");
                }
            }
            if json {
                print!("}},\"ambiguous\":{}", assessment.ambiguous);
                if migration {
                    print!(
                        r#","required_gates":["verify_effective_context","enroll_and_test_independent_access","test_recovery","review_and_authorize","verify_rollback"]"#
                    );
                }
                println!("}}");
            } else if migration {
                println!("Required: verify effective context; test independent access and recovery; review and authorize; verify rollback. No changes made.");
            }
        }
        _ => {
            eprintln!("Unknown command or arguments. See --help.");
            return Err(2);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}
