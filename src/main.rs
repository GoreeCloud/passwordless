#![forbid(unsafe_code)]
use gc_passwordless::{
    anchorvault, authority, fresh, freshguard, ledger, policyvault, recovery, recoveryanchor,
    recoveryapprove, recoveryseal, recoverytoken, signer,
};
use gc_passwordless::{
    assess, bounded_input, certificates, credential, keycompare, knownhosts, local,
    migration_status, policy, proof, radar, registry, ssh_profile, trust, CHECKS,
};
use std::{env, fs, io, process::ExitCode};

// Single source of truth for public command discovery. These are static ASCII
// syntax strings, never user input.
const COMMANDS: &[&str] = &[
    "status",
    "doctor",
    "capabilities",
    "audit ssh-config",
    "radar authorized-keys",
    "radar known-hosts",
    "radar compare-keys",
    "radar certificates",
    "migrate --dry-run",
    "policy default",
    "policy check",
    "device inspect",
    "cert inspect",
    "policy save DIR",
    "policy show DIR",
    "proof challenge",
    "proof verify",
    "device enroll DIR",
    "device status DIR ID",
    "device revoke DIR ID",
    "nonce issue DIR ID SESSION TTL",
    "nonce verify DIR ID SESSION",
    "trust anchor DIR PRINCIPAL",
    "trust krl DIR",
    "trust status DIR",
    "cert verify DIR PRINCIPAL CHALLENGE",
    "ssh profile",
    "signer fixture POLICY_DIR PRINCIPAL TTL",
    "certflow issue REG TRUST ID SESSION PRINCIPAL TTL",
    "certflow verify REG TRUST ID SESSION PRINCIPAL",
    "trust revision DIR PRINCIPAL",
    "trust successor OLD NEW PRINCIPAL EXPECTED_DIGEST",
    "authority init DIR SNAP PRINCIPAL DIGEST",
    "authority status DIR",
    "authority revoke DIR OLD NEW DIGEST",
    "authority issue DIR REG SNAP ID SESSION TTL",
    "authority verify DIR REG SNAP ID SESSION",
    "vault init DIR",
    "vault status DIR",
    "vault update DIR EXPECTED_REVISION",
    "vault history DIR",
    "recover inspect KIND DIR",
    "recover receipt KIND DIR",
    "recover compare KIND DIR DIGEST",
    "ledger init DIR AUTH SNAP",
    "ledger append DIR AUTH SNAP EXPECTED_HEAD",
    "ledger status DIR",
    "ledger verify DIR EXPECTED_HEAD",
    "ledger continuity DIR AUTH SNAP AUTHORITY_ID PRIOR_HEAD CURRENT_HEAD",
    "fresh key-id",
    "fresh prepare LEDGER AUTH SNAP HEAD NONCE TTL",
    "fresh verify LEDGER AUTH SNAP HEAD NONCE KEY_DIGEST",
    "guard issue DIR LEDGER AUTH SNAP HEAD KEY_DIGEST TTL",
    "guard verify DIR LEDGER AUTH SNAP HEAD NONCE",
    "ledger revoke DIR AUTH OLD NEW HEAD DIGEST",
    "recover reconcile LEDGER AUTH OLD NEW PRIOR_HEAD",
    "trust prove OLD NEW PRINCIPAL OLD_DIGEST NEW_DIGEST",
    "recover prepare LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST NONCE TTL",
    "recover verify LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST NONCE APPROVER_PIN",
    "recover token-issue DIR LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST APPROVER_PIN TTL",
    "recover token-verify DIR LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST NONCE",
    "recover token-status DIR",
    "recover journal-review PRIOR CURRENT PRIOR_RECEIPT",
    "recover seal-prepare DIR CONTEXT",
    "recover seal-verify DIR CONTEXT SIGNER_PIN",
    "recover anchor-prepare PRIOR CURRENT PRIOR_RECEIPT CONTEXT",
    "recover anchor-verify PRIOR CURRENT PRIOR_RECEIPT CONTEXT SIGNER_PIN",
    "recover anchor-init DIR JOURNAL CONTEXT SIGNER_PIN RECEIPT",
    "recover anchor-status DIR",
    "recover anchor-advance DIR PRIOR CURRENT EXPECTED_RECEIPT",
    "recover anchor-check DIR JOURNAL EXPECTED_RECEIPT",
    "recover custody-check DIR JOURNAL RECEIPT CONTEXT SIGNER_PIN REVISION",
    "recover custody-advance DIR PRIOR CURRENT RECEIPT CONTEXT SIGNER_PIN REVISION NEXT_RECEIPT",
    "recover forward-plan LEDGER AUTH OLD NEW PRIOR_HEAD NEXT_HEAD OLD_DIGEST NEW_DIGEST",
    "recover forward-check LEDGER AUTH OLD NEW PRIOR_HEAD NEXT_HEAD OLD_DIGEST NEW_DIGEST TARGET_AUTHORITY_SHA256 LEDGER_RECEIPT OLD_RECEIPT NEW_RECEIPT",
];
fn help() {
    println!("GoreeCloud Passwordless — owner-local development foundation\n");
    println!("Usage: gc-passwordless [--json] COMMAND [ARGUMENTS]\n       gc-passwordless --help | --version\n");
    println!("Commands:");
    for command in COMMANDS {
        println!("  {command}");
    }
    println!("\nAudit and migration read an untrusted normalized sshd -T transcript from stdin.");
    println!("Radar reads one authorized_keys or known_hosts file, or SSH certificates, from stdin and reports line numbers and fixed labels only.");
    println!("To compare servers: tail -n +1 FILE FILE | gc-passwordless radar compare-keys");
    println!("Policy check and public credential inspection also read explicit stdin.");
    println!("Owner-local writes require explicit stores. No host changes, production credential issuance, authentication or authorization. Signer fixture creates disposable CA certificates only.");
}
fn capabilities(json: bool) {
    if json {
        print!(r#"{{"schema":1,"implemented":["#);
        for (i, command) in COMMANDS.iter().enumerate() {
            if i != 0 {
                print!(",");
            }
            // Static ASCII command syntax, constrained by the inventory test.
            print!(r#""{command}""#);
        }
        println!(
            r#"],"credential_issuance":false,"fixture_certificate_issuance":true,"host_mutation":false}}"#
        );
    } else {
        for command in COMMANDS {
            println!("{command}");
        }
    }
}

fn presence(path: &str) -> &'static str {
    match fs::symlink_metadata(path) {
        Ok(_) => "entry_present",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "not_observed",
        Err(_) => "unknown",
    }
}

fn registry_error(e: registry::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("Registry operation rejected: {}", e.label());
    }
    2
}
fn trust_error(e: trust::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("Trust operation rejected: {}", e.label());
    }
    2
}
fn authority_error(e: authority::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("Authority operation rejected: {}", e.label());
    }
    2
}
fn authority_output(r: authority::State, json: bool) {
    if json {
        println!(
            r#"{{"schema":1,"status":"local_authority_record","authority_id":"{}","digest":"{}","krl_version":{},"freshness_verified":false,"authorized":false}}"#,
            r.id, r.digest, r.version
        );
    } else {
        println!("{}\n{}\n{}", r.id, r.digest, r.version);
    }
}
fn vault_error(e: policyvault::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("PolicyVault operation rejected: {}", e.label());
    }
    2
}
fn vault_output(r: &policyvault::Revision, json: bool) {
    if json {
        println!(
            r#"{{"schema":1,"status":"local_policy_revision","revision":"{}","certificate_ttl_seconds":{},"offline_ttl_seconds":{},"authorized":false}}"#,
            r.id, r.policy.certificate_ttl_seconds, r.policy.offline_ttl_seconds
        );
    } else {
        println!("{}", r.id);
        print!("{}", policy::canonical(r.policy));
    }
}
fn ledger_output(r: Result<ledger::Summary, ledger::Error>, json: bool) -> Result<(), u8> {
    match r {
        Ok(r) => {
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_ledger_validated","authority_id":"{}","head":"{}","krl_version":{},"entries":{},"freshness_verified":false,"authorized":false}}"#,
                    r.authority, r.head, r.version, r.count
                );
            } else {
                println!("{}\n{}\n{}\n{}", r.authority, r.head, r.version, r.count);
            }
            Ok(())
        }
        Err(e) => {
            if json {
                println!(
                    r#"{{"schema":1,"status":"{}","authorized":false}}"#,
                    e.label()
                );
            } else {
                eprintln!("Ledger operation refused: {}", e.label());
            }
            Err(2)
        }
    }
}
fn fresh_error(e: fresh::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("Checkpoint refused: {}", e.label());
    }
    2
}
fn guard_error(e: freshguard::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("FreshGuard refused: {}", e.label());
    }
    2
}
fn anchor_state(r: Result<anchorvault::State, freshguard::Error>, json: bool) -> Result<(), u8> {
    let r = r.map_err(|e| guard_error(e, json))?;
    if json {
        println!(
            r#"{{"schema":1,"status":"local_archive_anchor","receipt":"{}","context":"{}","signer_pin":"{}","revision":{},"freshness_verified":false,"rollback_resistant":false,"repair_authorized":false,"authorized":false}}"#,
            r.receipt, r.context, r.pin, r.revision
        );
    } else {
        println!("{}\n{}\n{}\n{}", r.receipt, r.context, r.pin, r.revision);
    }
    Ok(())
}
fn radar_error(e: radar::Error, json: bool) -> u8 {
    if json {
        println!(
            r#"{{"schema":1,"status":"{}","trusted":false,"authorized":false}}"#,
            e.label()
        );
    } else {
        eprintln!("CredentialRadar refused: {}", e.label());
    }
    2
}
fn radar_clock(json: bool) -> Result<u64, u8> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| radar_error(radar::Error::Unavailable, json))
}
fn radar_output(report: &radar::Report, source: &'static str, json: bool) {
    let flagged = report
        .entries
        .iter()
        .filter(|e| !e.findings.is_empty())
        .count();
    let hardware = report.entries.iter().filter(|e| e.hardware_backed).count();
    if !json {
        println!(
            "CredentialRadar: {} ({} entries, {flagged} with findings; untrusted input, unverified clock, no authorization)",
            report.status(),
            report.entries.len()
        );
        for e in &report.entries {
            let bits = e.bits.map_or(String::new(), |b| format!(", {b} bits"));
            let format = if e.hardware_backed {
                ", security-key format"
            } else {
                ""
            };
            println!("line {}: {}{bits}{format}", e.line, e.algorithm);
            for f in &e.findings {
                println!("  review: {}", f.label());
            }
            for a in &e.advisories {
                println!("  advisory: {}", a.label());
            }
        }
        return;
    }
    // Every interpolated value is a number or a fixed label.
    let list = |labels: Vec<&'static str>| -> String {
        labels
            .iter()
            .map(|l| format!("\"{l}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    let results: Vec<String> = report
        .entries
        .iter()
        .map(|e| {
            format!(
                r#"{{"line":{},"algorithm":"{}","bits":{},"hardware_backed":{},"findings":[{}],"advisories":[{}]}}"#,
                e.line,
                e.algorithm,
                e.bits.map_or("null".to_owned(), |b| b.to_string()),
                e.hardware_backed,
                list(e.findings.iter().map(|f| f.label()).collect()),
                list(e.advisories.iter().map(|a| a.label()).collect())
            )
        })
        .collect();
    println!(
        r#"{{"schema":1,"source":"{source}","status":"{}","entries":{},"entries_with_findings":{flagged},"hardware_backed_entries":{hardware},"clock_verified":false,"trusted":false,"authorized":false,"host_mutation":false,"results":[{}]}}"#,
        report.status(),
        report.entries.len(),
        results.join(",")
    );
}
fn comparison_output(c: &keycompare::Comparison, json: bool) {
    let labels = |findings: &[radar::Finding]| -> Vec<&'static str> {
        findings.iter().map(|f| f.label()).collect()
    };
    if !json {
        println!(
            "CredentialRadar: {} ({} files, {} entries, {} distinct keys, {} in several files; untrusted input, no authorization)",
            c.status(), c.files, c.entries, c.distinct, c.shared.len()
        );
        if c.unusable > 0 {
            println!(
                "{} entries could not be compared; review each file with radar authorized-keys",
                c.unusable
            );
        }
        for (i, k) in c.shared.iter().enumerate() {
            println!("key {}: {}, {} bits", i + 1, k.algorithm, k.bits);
            for p in &k.places {
                println!(
                    "  file {} line {}: {}, {}",
                    p.file,
                    p.line,
                    if p.limited { "limited" } else { "not limited" },
                    if p.expires { "expires" } else { "no expiry" }
                );
            }
            for l in labels(&k.findings) {
                println!("  review: {l}");
            }
            for a in &k.advisories {
                println!("  advisory: {}", a.label());
            }
        }
        return;
    }
    // Every interpolated value is a number, a boolean or a fixed label.
    let list = |labels: Vec<&'static str>| -> String {
        labels
            .iter()
            .map(|l| format!("\"{l}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    let results: Vec<String> = c
        .shared
        .iter()
        .map(|k| {
            let places: Vec<String> = k
                .places
                .iter()
                .map(|p| {
                    format!(
                        r#"{{"file":{},"line":{},"limited":{},"expires":{}}}"#,
                        p.file, p.line, p.limited, p.expires
                    )
                })
                .collect();
            format!(
                r#"{{"algorithm":"{}","bits":{},"hardware_backed":{},"places":[{}],"findings":[{}],"advisories":[{}]}}"#,
                k.algorithm,
                k.bits,
                k.hardware_backed,
                places.join(","),
                list(labels(&k.findings)),
                list(k.advisories.iter().map(|a| a.label()).collect())
            )
        })
        .collect();
    println!(
        r#"{{"schema":1,"source":"untrusted_stdin_authorized_keys_files","status":"{}","files":{},"entries":{},"unusable_entries":{},"distinct_keys":{},"shared_keys":{},"trusted":false,"authorized":false,"host_mutation":false,"results":[{}]}}"#,
        c.status(),
        c.files,
        c.entries,
        c.unusable,
        c.distinct,
        c.shared.len(),
        results.join(",")
    );
}
fn freshguard_revision(s: &str, json: bool) -> Result<u64, u8> {
    let n = s
        .parse::<u64>()
        .map_err(|_| guard_error(freshguard::Error::Input, json))?;
    if n.to_string() != s {
        return Err(guard_error(freshguard::Error::Input, json));
    }
    Ok(n)
}
// Fixed labels only; never interpolate rejected input or OS error text.
fn cli_refusal(json: bool, status: &'static str, message: &'static str) -> u8 {
    if json {
        println!(r#"{{"schema":1,"status":"{status}","authorized":false}}"#);
    } else {
        eprintln!("{message}");
    }
    2
}
fn run() -> Result<(), u8> {
    let raw: Vec<_> = env::args_os().skip(1).collect();
    let json_requested = raw.first().is_some_and(|a| a == "--json");
    let mut args: Vec<String> = raw
        .into_iter()
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| {
            cli_refusal(
                json_requested,
                "invalid_argument_encoding",
                "Invalid argument encoding. See --help.",
            )
        })?;
    if args.is_empty() || args == ["--help"] {
        help();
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
        ["recover", "forward-check", l, a, old, new, head, next, od, nd, target, lr, orr, nr] => {
            use std::path::Path;
            let c = recovery::ForwardContext {
                ledger: Path::new(l),
                authority: Path::new(a),
                old: Path::new(old),
                new: Path::new(new),
                prior_head: head,
                next_head: next,
                old_digest: od,
                new_digest: nd,
            };
            let e = recovery::ForwardExpected {
                target_authority_sha256: target,
                ledger_receipt: lr,
                old_receipt: orr,
                new_receipt: nr,
            };
            let key = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            let r = recovery::forward_check(&c, &e, &key)
                .map_err(|_| fresh_error(fresh::Error::Context, json))?;
            let unobstructed = r.unobstructed();
            if json {
                println!(
                    r#"{{"schema":1,"status":"forward_postconditions_matched","authority_marker":{},"ledger_marker":{},"unobstructed":{},"target_authority_matched":true,"published_receipts_matched":true,"additive_revocation_verified":true,"freshness_verified":false,"execution_provenance_verified":false,"store_mutation":false,"repair_authorized":false,"authorized":false}}"#,
                    r.authority_marker, r.ledger_marker, unobstructed
                );
            } else {
                println!("Forward postconditions matched; authority marker {}, ledger marker {}, unobstructed {}; no repair authorization.",r.authority_marker,r.ledger_marker,unobstructed);
            }
            if !unobstructed {
                return Err(2);
            }
        }

        ["recover", "forward-plan", l, a, old, new, head, next, od, nd] => {
            use std::path::Path;
            let c = recovery::ForwardContext {
                ledger: Path::new(l),
                authority: Path::new(a),
                old: Path::new(old),
                new: Path::new(new),
                prior_head: head,
                next_head: next,
                old_digest: od,
                new_digest: nd,
            };
            let key = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            let p = recovery::forward_plan(&c, &key)
                .map_err(|_| fresh_error(fresh::Error::Context, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"forward_activation_plan_prepared","evidence":"{}","next_head":"{}","target_version":{},"current_authority_sha256":"{}","target_authority_sha256":"{}","ledger_receipt":"{}","old_receipt":"{}","new_receipt":"{}","additive_revocation_verified":true,"store_mutation":false,"repair_authorized":false,"authorized":false}}"#,
                    p.evidence,
                    p.next_head,
                    p.target_version,
                    p.current_authority_sha256,
                    p.target_authority_sha256,
                    p.ledger_receipt,
                    p.old_receipt,
                    p.new_receipt
                );
            } else {
                println!("Forward activation proposal (not authorized):\nevidence={}\nnext_head={}\ntarget_version={}\ncurrent_authority_sha256={}\ntarget_authority_sha256={}\nledger_receipt={}\nold_receipt={}\nnew_receipt={}",p.evidence,p.next_head,p.target_version,p.current_authority_sha256,p.target_authority_sha256,p.ledger_receipt,p.old_receipt,p.new_receipt);
            }
        }

        ["recover", "custody-check", dir, journal, receipt, context, pin, rev] => {
            use std::path::Path;
            let revision = freshguard_revision(rev, json)?;
            let e = anchorvault::Expected {
                receipt,
                context,
                pin,
                revision,
            };
            anchor_state(
                anchorvault::custody_check(Path::new(dir), Path::new(journal), &e),
                json,
            )?;
        }
        ["recover", "custody-advance", dir, prior, current, receipt, context, pin, rev, next] => {
            use std::path::Path;
            let revision = freshguard_revision(rev, json)?;
            let e = anchorvault::Expected {
                receipt,
                context,
                pin,
                revision,
            };
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            anchor_state(
                anchorvault::custody_advance(
                    Path::new(dir),
                    Path::new(prior),
                    Path::new(current),
                    &e,
                    next,
                    &input,
                ),
                json,
            )?;
        }

        ["recover", "anchor-init", dir, journal, context, pin, receipt] => {
            use std::path::Path;
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            anchor_state(
                anchorvault::init(
                    Path::new(dir),
                    Path::new(journal),
                    context,
                    pin,
                    receipt,
                    &input,
                ),
                json,
            )?;
        }
        ["recover", "anchor-status", dir] => {
            anchor_state(anchorvault::status(std::path::Path::new(dir)), json)?
        }
        ["recover", "anchor-advance", dir, prior, current, receipt] => {
            use std::path::Path;
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            anchor_state(
                anchorvault::advance(
                    Path::new(dir),
                    Path::new(prior),
                    Path::new(current),
                    receipt,
                    &input,
                ),
                json,
            )?;
        }
        ["recover", "anchor-check", dir, journal, receipt] => {
            use std::path::Path;
            anchor_state(
                anchorvault::check(Path::new(dir), Path::new(journal), receipt),
                json,
            )?;
        }

        ["recover", "anchor-prepare", prior, current, receipt, archive] => {
            use std::path::Path;
            let c = recoveryanchor::Context {
                prior: Path::new(prior),
                current: Path::new(current),
                receipt,
                archive,
            };
            let m = recoveryanchor::prepare(&c).map_err(|e| fresh_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"unsigned_journal_link_prepared","namespace":"{}","message":"{}","authorized":false}}"#,
                    recoveryanchor::NAMESPACE,
                    m.replace('\n', "\\n")
                );
            } else {
                print!("{m}");
            }
        }
        ["recover", "anchor-verify", prior, current, receipt, archive, pin] => {
            use std::path::Path;
            let c = recoveryanchor::Context {
                prior: Path::new(prior),
                current: Path::new(current),
                receipt,
                archive,
            };
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            let next = recoveryanchor::verify(&c, pin, &input).map_err(|e| fresh_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"signed_journal_link_verified","next_receipt":"{next}","signature_verified":true,"history_preserved":true,"freshness_verified":false,"outcome_provenance_verified":false,"repair_authorized":false,"authorized":false}}"#
                );
            } else {
                println!("{next}");
            }
        }

        ["recover", "seal-prepare", dir, context] => {
            let m = recoveryseal::prepare(std::path::Path::new(dir), context)
                .map_err(|e| fresh_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"unsigned_journal_seal_prepared","namespace":"{}","message":"{}","authorized":false}}"#,
                    recoveryseal::NAMESPACE,
                    m.replace('\n', "\\n")
                );
            } else {
                print!("{m}");
            }
        }
        ["recover", "seal-verify", dir, context, pin] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            recoveryseal::verify(std::path::Path::new(dir), context, pin, &input)
                .map_err(|e| fresh_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"signed_journal_seal_verified","signature_verified":true,"exact_receipt_matched":true,"freshness_verified":false,"outcome_provenance_verified":false,"repair_authorized":false,"authorized":false}}"#
                );
            } else {
                println!(
                    "Signed journal seal matches exact observed contents; no repair authorization."
                );
            }
        }

        ["recover", "journal-review", prior, current, pin] => {
            let result = recovery::journal_review(
                std::path::Path::new(prior),
                std::path::Path::new(current),
                pin,
            );
            let status = match result {
                Ok(true) => "compatible_history",
                Ok(false) => "history_mismatch",
                Err(_) => "journal_review_refused",
            };
            if json {
                println!(
                    r#"{{"schema":1,"status":"{status}","freshness_verified":false,"provenance_verified":false,"repair_authorized":false,"authorized":false}}"#
                );
            } else {
                println!("Recovery journal review: {status}; no repair authorization.");
            }
            if !matches!(result, Ok(true)) {
                return Err(2);
            }
        }
        ["recover", "token-status", dir] => {
            let r = recoverytoken::status(std::path::Path::new(dir))
                .map_err(|e| guard_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_recovery_journal","entries":{},"verified":{},"rejected":{},"expired":{},"superseded":{},"latest":"{}","repair_authorized":false,"authorized":false}}"#,
                    r.entries, r.verified, r.rejected, r.expired, r.superseded, r.latest
                );
            } else {
                println!("Recovery journal: {} entries, {} verified, {} rejected, {} expired, {} superseded; latest {}; no repair authorization.",r.entries,r.verified,r.rejected,r.expired,r.superseded,r.latest);
            }
            if r.latest == "consumed_pending" {
                return Err(2);
            }
        }

        ["recover", "token-issue", dir, l, a, old, new, h, od, nd, pin, ttl] => {
            use std::path::Path;
            let c = recoveryapprove::Context {
                ledger: Path::new(l),
                authority: Path::new(a),
                old: Path::new(old),
                new: Path::new(new),
                head: h,
                old_digest: od,
                new_digest: nd,
                nonce: "",
            };
            let ttl = ttl
                .parse::<u64>()
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            let key = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            let m = recoverytoken::issue(Path::new(dir), &c, &key, pin, ttl)
                .map_err(|e| guard_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"recovery_review_challenge_issued","namespace":"goreecloud-passwordless-recoverytoken-v1","message":"{}","repair_authorized":false,"authorized":false}}"#,
                    m.replace('\n', "\\n")
                );
            } else {
                print!("{m}");
            }
        }
        ["recover", "token-verify", dir, l, a, old, new, h, od, nd, n] => {
            use std::path::Path;
            let c = recoveryapprove::Context {
                ledger: Path::new(l),
                authority: Path::new(a),
                old: Path::new(old),
                new: Path::new(new),
                head: h,
                old_digest: od,
                new_digest: nd,
                nonce: n,
            };
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            recoverytoken::verify(Path::new(dir), &c, &input).map_err(|e| guard_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"single_use_recovery_review_verified","single_use_consumed":true,"signature_verified":true,"additive_revocation_verified":true,"repair_authorized":false,"authorized":false}}"#
                );
            } else {
                println!(
                    "Single-use recovery review verified and consumed; no repair authorization."
                );
            }
        }

        ["recover", "prepare", l, a, old, new, h, od, nd, n, last]
        | ["recover", "verify", l, a, old, new, h, od, nd, n, last] => {
            use std::path::Path;
            let c = recoveryapprove::Context {
                ledger: Path::new(l),
                authority: Path::new(a),
                old: Path::new(old),
                new: Path::new(new),
                head: h,
                old_digest: od,
                new_digest: nd,
                nonce: n,
            };
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            if parts[1] == "prepare" {
                let ttl = last
                    .parse::<u64>()
                    .map_err(|_| fresh_error(fresh::Error::Input, json))?;
                let m =
                    recoveryapprove::prepare(&c, &input, ttl).map_err(|e| fresh_error(e, json))?;
                if json {
                    println!(
                        r#"{{"schema":1,"status":"unsigned_recovery_review_prepared","namespace":"{}","message":"{}","repair_authorized":false,"authorized":false}}"#,
                        recoveryapprove::NAMESPACE,
                        m.replace('\n', "\\n")
                    );
                } else {
                    print!("{m}");
                }
            } else {
                recoveryapprove::verify(&c, last, &input).map_err(|e| fresh_error(e, json))?;
                if json {
                    println!(
                        r#"{{"schema":1,"status":"signed_recovery_review_verified","signature_verified":true,"additive_revocation_verified":true,"nonce_consumed":false,"store_mutation":false,"repair_authorized":false,"authorized":false}}"#
                    );
                } else {
                    println!("Signed recovery review evidence verified; no repair authorization.");
                }
            }
        }

        ["trust", "prove", old, new, p, od, nd] => {
            let key = bounded_input(io::stdin().lock())
                .map_err(|_| trust_error(trust::Error::Input, json))?;
            let r = trust::prove(
                std::path::Path::new(old),
                std::path::Path::new(new),
                p,
                od,
                nd,
                &key,
            )
            .map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"explicit_{}_addition_verified","old_count":{},"new_count":{},"krl_version":{},"additive_revocation_verified":true,"general_krl_supported":false,"freshness_verified":false,"repair_authorized":false,"authorized":false}}"#,
                    r.key_type, r.old_count, r.new_count, r.version
                );
            } else {
                println!("Explicit {} addition verified: {} to {} entries, version {}; no repair authorization.",r.key_type,r.old_count,r.new_count,r.version);
            }
        }

        ["recover", "reconcile", l, a, old, new, head] => {
            use std::path::Path;
            match recovery::reconcile(
                Path::new(l),
                Path::new(a),
                Path::new(old),
                Path::new(new),
                head,
            ) {
                Ok(r) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","authority_marker":{},"ledger_marker":{},"successor_present":{},"prior_head_matched":{},"additive_revocation_verified":false,"store_mutation":false,"repair_authorized":false,"authorized":false}}"#,
                            r.status,
                            r.authority_marker,
                            r.ledger_marker,
                            r.successor_present,
                            r.prior_head_matched
                        );
                    } else {
                        println!("{}; authority marker {}, ledger marker {}, successor present {}, prior head matched {}; no repair authorization",r.status,r.authority_marker,r.ledger_marker,r.successor_present,r.prior_head_matched);
                    }
                    if !r.unobstructed() {
                        return Err(2);
                    }
                }
                Err(_) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"reconciliation_refused","store_mutation":false,"repair_authorized":false,"authorized":false}}"#
                        );
                    } else {
                        eprintln!("Reconciliation refused.");
                    }
                    return Err(2);
                }
            }
        }

        ["ledger", "revoke", dir, auth, old, new, head, digest] => {
            let key = match bounded_input(io::stdin().lock()) {
                Ok(v) => v,
                Err(_) => return ledger_output(Err(ledger::Error::Input), json),
            };
            let c = ledger::Revoke {
                authority: std::path::Path::new(auth),
                old: std::path::Path::new(old),
                new: std::path::Path::new(new),
                head,
                digest,
                key: &key,
            };
            ledger_output(ledger::revoke(std::path::Path::new(dir), &c), json)?;
        }

        ["guard", "issue", dir, l, a, s, h, pin, ttl] => {
            let ttl = ttl
                .parse::<u64>()
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            let c = freshguard::Issue {
                ledger: std::path::Path::new(l),
                authority: std::path::Path::new(a),
                snapshot: std::path::Path::new(s),
                head: h,
                pin,
                ttl,
            };
            let m = freshguard::issue(std::path::Path::new(dir), &c)
                .map_err(|e| guard_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"guard_challenge_issued","namespace":"goreecloud-passwordless-freshguard-v1","message":"{}","authorized":false}}"#,
                    m.replace('\n', "\\n")
                );
            } else {
                print!("{m}");
            }
        }
        ["guard", "verify", dir, l, a, s, h, n] => {
            let c = fresh::Context {
                ledger: std::path::Path::new(l),
                authority: std::path::Path::new(a),
                snapshot: std::path::Path::new(s),
                head: h,
                nonce: n,
            };
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| guard_error(freshguard::Error::Input, json))?;
            freshguard::verify(std::path::Path::new(dir), &c, &input)
                .map_err(|e| guard_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"single_use_checkpoint_verified","single_use_consumed":true,"signature_verified":true,"time_window_verified":true,"active_revision_matched":true,"revocation_freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!("Local checkpoint verified and consumed; no authorization.");
            }
        }

        ["fresh", "key-id"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| fresh_error(fresh::Error::Input, json))?;
            let id = fresh::key_id(&input).map_err(|e| fresh_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"checkpoint_key_digest","key_digest":"{id}","authorized":false}}"#
                );
            } else {
                println!("{id}");
            }
        }
        ["fresh", "prepare", l, a, s, h, n, ttl] | ["fresh", "verify", l, a, s, h, n, ttl] => {
            let c = fresh::Context {
                ledger: std::path::Path::new(l),
                authority: std::path::Path::new(a),
                snapshot: std::path::Path::new(s),
                head: h,
                nonce: n,
            };
            if parts[1] == "prepare" {
                let ttl = ttl
                    .parse::<u64>()
                    .map_err(|_| fresh_error(fresh::Error::Input, json))?;
                let m = fresh::prepare(&c, ttl).map_err(|e| fresh_error(e, json))?;
                if json {
                    println!(
                        r#"{{"schema":1,"status":"unsigned_checkpoint_prepared","namespace":"{}","message":"{}","authorized":false}}"#,
                        fresh::NAMESPACE,
                        m.replace('\n', "\\n")
                    );
                } else {
                    print!("{m}");
                }
            } else {
                let input = bounded_input(io::stdin().lock())
                    .map_err(|_| fresh_error(fresh::Error::Input, json))?;
                fresh::verify(&c, ttl, &input).map_err(|e| fresh_error(e, json))?;
                if json {
                    println!(
                        r#"{{"schema":1,"status":"signed_local_checkpoint_verified","signature_verified":true,"time_window_verified":true,"active_revision_matched":true,"nonce_consumed":false,"revocation_freshness_verified":false,"authorized":false}}"#
                    );
                } else {
                    println!("Signed local checkpoint verified; no access authorization.");
                }
            }
        }

        ["ledger", "init", dir, auth, snap] | ["ledger", "append", dir, auth, snap, _] => {
            let d = std::path::Path::new(dir);
            let a = std::path::Path::new(auth);
            let s = std::path::Path::new(snap);
            let r = if parts[1] == "init" {
                ledger::init(d, a, s)
            } else {
                ledger::append(d, a, s, parts[5])
            };
            ledger_output(r, json)?;
        }
        ["ledger", "continuity", dir, auth, snap, id, prior, current] => {
            use std::path::Path;
            let pins = ledger::ContinuityPins {
                authority: id,
                prior,
                current,
            };
            let r =
                match ledger::continuity(Path::new(dir), Path::new(auth), Path::new(snap), &pins) {
                    Ok(r) => r,
                    Err(e) => return ledger_output(Err(e), json),
                };
            if json {
                println!(
                    r#"{{"schema":1,"status":"trust_continuity_matched","prior_version":{},"current_version":{},"observed_advances":{},"entries":{},"active_authority_matched":true,"retained_checkpoints_matched":true,"freshness_verified":false,"signer_authenticated":false,"complete_revocation_history_verified":false,"rollback_resistance_verified":false,"trust_records_modified":false,"authorized":false}}"#,
                    r.prior_version, r.current_version, r.observed_advances, r.entries
                );
            } else {
                println!("Trust continuity matched: {} -> {}, {} observed advances; no access authorization.",
                         r.prior_version, r.current_version, r.observed_advances);
            }
        }
        ["ledger", "status", dir] | ["ledger", "verify", dir, _] => {
            let d = std::path::Path::new(dir);
            let r = if parts[1] == "status" {
                ledger::status(d)
            } else {
                ledger::verify(d, parts[3])
            };
            ledger_output(r, json)?;
        }

        ["recover", "receipt", kind, dir] | ["recover", "compare", kind, dir, _] => {
            let result = recovery::Kind::parse(kind).ok_or(()).and_then(|k| {
                let p = std::path::Path::new(dir);
                if parts[1] == "receipt" {
                    recovery::receipt(p, k)
                        .map(|d| (Some(d), true))
                        .map_err(|_| ())
                } else {
                    recovery::compare(p, k, parts[4])
                        .map(|m| (None, m))
                        .map_err(|_| ())
                }
            });
            match result {
                Ok((Some(d), _)) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"local_recovery_receipt","digest":"{d}","freshness_verified":false,"authorized":false}}"#
                        );
                    } else {
                        println!("{d}");
                    }
                }
                Ok((None, m)) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"local_recovery_comparison","matches":{m},"freshness_verified":false,"authorized":false}}"#
                        );
                    } else {
                        println!("Receipt matches: {m}; no repair authorization.");
                    }
                    if !m {
                        return Err(2);
                    }
                }
                Err(()) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"recovery_receipt_refused","authorized":false}}"#
                        );
                    } else {
                        eprintln!("Recovery receipt refused.");
                    }
                    return Err(2);
                }
            }
        }
        ["recover", "inspect", kind, dir] => {
            let result = recovery::Kind::parse(kind).ok_or(()).and_then(|k| {
                recovery::inspect(std::path::Path::new(dir), k)
                    .map(|r| (k, r))
                    .map_err(|_| ())
            });
            match result {
                Ok((k, r)) => {
                    let status = r.status();
                    if json {
                        println!(
                            r#"{{"schema":1,"kind":"{}","status":"{status}","published":{},"markers":{},"stages":{},"unknown":{},"unsafe_entries":{},"valid":{},"invalid":{},"complete":{},"changed":{},"store_mutation":false,"repair_authorized":false,"authorized":false}}"#,
                            k.label(),
                            r.published,
                            r.markers,
                            r.stages,
                            r.unknown,
                            r.unsafe_entries,
                            r.valid,
                            r.invalid,
                            r.complete,
                            r.changed
                        );
                    } else {
                        println!("{}: {status}; published {}, markers {}, stages {}, unknown {}, unsafe {}, valid {}, invalid {}; no repair authorized",k.label(),r.published,r.markers,r.stages,r.unknown,r.unsafe_entries,r.valid,r.invalid);
                    }
                    if status != "no_observed_obstruction" {
                        return Err(2);
                    }
                }
                Err(()) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"recovery_inspection_refused","store_mutation":false,"repair_authorized":false,"authorized":false}}"#
                        );
                    } else {
                        eprintln!("Recovery inspection refused.");
                    }
                    return Err(2);
                }
            }
        }
        ["status"] => {
            if json {
                println!(
                    r#"{{"schema":1,"mode":"owner_local_development","runtime":"development","authentication":"not_implemented","host_mutation":false}}"#
                );
            } else {
                println!("Development foundation | owner-local policy storage | authentication not implemented");
            }
        }
        ["capabilities"] => capabilities(json),
        ["vault", "init", dir] | ["vault", "update", dir, _] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| vault_error(policyvault::Error::Input, json))?;
            let p = std::path::Path::new(dir);
            let r = if parts[1] == "init" {
                policyvault::init(p, &input)
            } else {
                policyvault::update(p, parts[3], &input)
            }
            .map_err(|e| vault_error(e, json))?;
            vault_output(&r, json);
        }
        ["vault", "status", dir] | ["vault", "history", dir] => {
            let h = policyvault::history(std::path::Path::new(dir))
                .map_err(|e| vault_error(e, json))?;
            if parts[1] == "status" {
                vault_output(h.last().ok_or(2u8)?, json);
            } else if json {
                print!(
                    r#"{{"schema":1,"status":"local_policy_history","authorized":false,"revisions":["#
                );
                for (i, r) in h.iter().enumerate() {
                    if i > 0 {
                        print!(",");
                    }
                    print!(
                        r#"{{"revision":"{}","certificate_ttl_seconds":{},"offline_ttl_seconds":{}}}"#,
                        r.id, r.policy.certificate_ttl_seconds, r.policy.offline_ttl_seconds
                    );
                }
                println!("]}}");
            } else {
                for r in h {
                    vault_output(&r, false);
                }
            }
        }
        ["authority", "init", dir, snap, p, digest] => {
            let r = authority::init(
                std::path::Path::new(dir),
                std::path::Path::new(snap),
                p,
                digest,
            )
            .map_err(|e| authority_error(e, json))?;
            authority_output(r, json);
        }
        ["authority", "status", dir] => {
            authority_output(
                authority::status(std::path::Path::new(dir))
                    .map_err(|e| authority_error(e, json))?,
                json,
            );
        }
        ["authority", "revoke", dir, old, new, digest] => {
            let key = bounded_input(io::stdin().lock())
                .map_err(|_| authority_error(authority::Error::Input, json))?;
            let r = authority::advance(
                std::path::Path::new(dir),
                std::path::Path::new(old),
                std::path::Path::new(new),
                digest,
                &key,
            )
            .map_err(|e| authority_error(e, json))?;
            authority_output(r, json);
        }
        ["authority", "issue", dir, reg, snap, id, session, ttl] => {
            let ttl = ttl
                .parse::<u64>()
                .map_err(|_| authority_error(authority::Error::Input, json))?;
            let (n, d, a) = authority::issue(
                std::path::Path::new(dir),
                std::path::Path::new(reg),
                std::path::Path::new(snap),
                id,
                session,
                ttl,
            )
            .map_err(|e| authority_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"managed_challenge_issued","challenge":"{n}","trust_snapshot":"{d}","authority_id":"{a}","namespace":"goreecloud-passwordless-managed-v1","authorized":false}}"#
                );
            } else {
                println!("{n}\n{d}\n{a}");
            }
        }
        ["authority", "verify", dir, reg, snap, id, session] => {
            let sig = bounded_input(io::stdin().lock())
                .map_err(|_| authority_error(authority::Error::Input, json))?;
            authority::verify(
                std::path::Path::new(dir),
                std::path::Path::new(reg),
                std::path::Path::new(snap),
                id,
                session,
                &sig,
            )
            .map_err(|e| authority_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"managed_local_challenge_verified","single_use_consumed":true,"active_revision_matched":true,"freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!("Managed local challenge verified; no access authorization.");
            }
        }
        ["certflow", "issue", reg, trust_dir, id, session, p, ttl] => {
            let ttl = ttl
                .parse::<u64>()
                .map_err(|_| registry_error(registry::Error::Input, json))?;
            let (nonce, snapshot) = registry::issue_cert(
                std::path::Path::new(reg),
                std::path::Path::new(trust_dir),
                id,
                session,
                p,
                ttl,
            )
            .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"certificate_challenge_issued","challenge":"{nonce}","trust_snapshot":"{snapshot}","namespace":"goreecloud-passwordless-certflow-v1","authorized":false}}"#
                );
            } else {
                println!("{nonce}\n{snapshot}");
            }
        }
        ["certflow", "verify", reg, trust_dir, id, session, p] => {
            let sig = bounded_input(io::stdin().lock())
                .map_err(|_| registry_error(registry::Error::Input, json))?;
            registry::verify_cert(
                std::path::Path::new(reg),
                std::path::Path::new(trust_dir),
                id,
                session,
                p,
                &sig,
            )
            .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_certificate_challenge_verified","single_use_consumed":true,"enrolled_subject_matched":true,"trust_snapshot_matched":true,"identity_verified":false,"session_authenticated":false,"revocation_freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!(
                    "Local certificate challenge verified and consumed; no access authorization."
                );
            }
        }
        ["trust", "revision", dir, p] => {
            let r =
                trust::revision(std::path::Path::new(dir), p).map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_snapshot_revision","digest":"{}","krl_version":{},"freshness_verified":false,"authorized":false}}"#,
                    r.digest, r.version
                );
            } else {
                println!("{}\n{}", r.digest, r.version);
            }
        }
        ["trust", "successor", old, new, p, expected] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| trust_error(trust::Error::Input, json))?;
            let r = trust::successor(
                std::path::Path::new(old),
                std::path::Path::new(new),
                p,
                expected,
                &input,
            )
            .map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_successor_staged","parent_digest":"{expected}","digest":"{}","krl_version":{},"activated":false,"freshness_verified":false,"authorized":false}}"#,
                    r.digest, r.version
                );
            } else {
                println!("{}\n{}", r.digest, r.version);
            }
        }
        ["signer", "fixture", dir, principal, ttl] => {
            let result = (|| {
                let ttl = ttl.parse::<u32>().map_err(|_| signer::Error::Input)?;
                let subject =
                    bounded_input(io::stdin().lock()).map_err(|_| signer::Error::Input)?;
                signer::issue(std::path::Path::new(dir), principal, ttl, &subject)
            })();
            match result {
                Ok(v) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"ephemeral_fixture_certificate_issued","ca_public_key":"{}","certificate":"{}","ttl_seconds":{},"production_authority":false,"authorized":false}}"#,
                            v.ca, v.certificate, v.ttl
                        );
                    } else {
                        println!("{}\n{}", v.ca, v.certificate);
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","authorized":false}}"#,
                            e.label()
                        );
                    } else {
                        eprintln!("Fixture issuer rejected: {}", e.label());
                    }
                    return Err(2);
                }
            }
        }
        ["ssh", "profile"] => {
            if json {
                println!(
                    r#"{{"schema":1,"status":"strict_ssh_client_profile_available","network_connection":false,"explicit_host_key_required":true,"explicit_identity_required":true,"authorized":false}}"#
                );
            } else {
                print!("{}", ssh_profile::PROFILE);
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
        ["trust", "anchor", dir, principal] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| trust_error(trust::Error::Input, json))?;
            trust::anchor(std::path::Path::new(dir), principal, &input)
                .map_err(|e| trust_error(e, json))?;
            if json {
                println!(r#"{{"schema":1,"status":"local_ca_anchor_created","authorized":false}}"#);
            } else {
                println!("Local CA anchor created; KRL required before verification.");
            }
        }
        ["trust", "krl", dir] => {
            use std::io::Read;
            let mut input = Vec::new();
            io::stdin()
                .lock()
                .take(65537)
                .read_to_end(&mut input)
                .map_err(|_| trust_error(trust::Error::Input, json))?;
            trust::import_krl(std::path::Path::new(dir), &input)
                .map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_krl_snapshot_created","freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!("Local KRL snapshot created; freshness not established.");
            }
        }
        ["trust", "status", dir] => {
            let ready =
                trust::status(std::path::Path::new(dir)).map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_anchor_present","krl_present":{ready},"freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!("Local anchor present; KRL present: {ready}; freshness not established.");
            }
        }
        ["cert", "verify", dir, principal, challenge] => {
            let sig = bounded_input(io::stdin().lock())
                .map_err(|_| trust_error(trust::Error::Input, json))?;
            trust::verify(std::path::Path::new(dir), principal, challenge, &sig)
                .map_err(|e| trust_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_certificate_signature_verified","ca_snapshot_matched":true,"krl_snapshot_checked":true,"freshness_verified":false,"authorized":false}}"#
                );
            } else {
                println!("Certificate signature verified against local CA and KRL snapshot; no freshness or access authorization.");
            }
        }
        ["device", "enroll", dir] => {
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                cli_refusal(json, "invalid_bounded_input", "Registry input rejected.")
            })?;
            let id = registry::enroll(std::path::Path::new(dir), &input)
                .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"registered_local_key","device_id":"{id}","identity_verified":false,"authorized":false}}"#
                );
            } else {
                println!("{id}");
            }
        }
        ["device", "status", dir, id] => {
            let (status, active) = registry::status(std::path::Path::new(dir), id)
                .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"{status}","challenge_record_present":{active},"identity_verified":false,"authorized":false}}"#
                );
            } else {
                println!("{status}; challenge record present: {active}");
            }
        }
        ["device", "revoke", dir, id] => {
            registry::revoke(std::path::Path::new(dir), id).map_err(|e| registry_error(e, json))?;
            if json {
                println!(r#"{{"schema":1,"status":"revoked_local_key","authorized":false}}"#);
            } else {
                println!("Local key revoked.");
            }
        }
        ["nonce", "issue", dir, id, session, ttl] => {
            let ttl = ttl
                .parse::<u64>()
                .map_err(|_| registry_error(registry::Error::Input, json))?;
            let nonce = registry::issue(std::path::Path::new(dir), id, session, ttl)
                .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"challenge_issued","challenge":"{nonce}","ttl_seconds":{ttl},"namespace":"goreecloud-passwordless-nonce-v1","message_format":"device_id_session_nonce_v1","session_authenticated":false,"authorized":false}}"#
                );
            } else {
                println!("{nonce}");
            }
        }
        ["nonce", "verify", dir, id, session] => {
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                cli_refusal(json, "invalid_bounded_input", "Signature input rejected.")
            })?;
            registry::verify(std::path::Path::new(dir), id, session, &input)
                .map_err(|e| registry_error(e, json))?;
            if json {
                println!(
                    r#"{{"schema":1,"status":"local_challenge_signature_verified","single_use_consumed":true,"identity_verified":false,"session_authenticated":false,"authorized":false}}"#
                );
            } else {
                println!("Local challenge signature verified and consumed; no identity or access authorization.");
            }
        }
        ["policy", "save", dir] | ["policy", "show", dir] => {
            let save = parts[1] == "save";
            let path = std::path::Path::new(dir);
            let result = if save {
                let input = bounded_input(io::stdin().lock()).map_err(|_| {
                    cli_refusal(json, "invalid_bounded_input", "Policy input rejected.")
                })?;
                local::save(path, &input)
            } else {
                local::load(path)
            };
            match result {
                Ok(p) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","certificate_ttl_seconds":{},"offline_ttl_seconds":{},"enforced":false,"authorized":false}}"#,
                            if save {
                                "policy_created"
                            } else {
                                "policy_loaded"
                            },
                            p.certificate_ttl_seconds,
                            p.offline_ttl_seconds
                        );
                    } else {
                        print!("{}", policy::canonical(p));
                    }
                }
                Err(_) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"local_policy_rejected_or_indeterminate","enforced":false,"authorized":false}}"#
                        );
                    } else {
                        eprintln!("Local policy operation rejected or indeterminate; inspect store before retrying.");
                    }
                    return Err(2);
                }
            }
        }
        ["proof", "challenge"] => {
            let token = local::random_hex().map_err(|_| {
                cli_refusal(json, "challenge_unavailable", "Challenge unavailable.")
            })?;
            if json {
                println!(
                    r#"{{"schema":1,"challenge":"{token}","namespace":"{}","retained":false,"authorized":false}}"#,
                    proof::NAMESPACE
                );
            } else {
                println!("{token}");
            }
        }
        ["proof", "verify"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| cli_refusal(json, "invalid_bounded_input", "Proof input rejected."))?;
            match proof::verify(&input) {
                Ok(()) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"signature_matches_supplied_tuple","freshness_verified":false,"trusted":false,"authorized":false}}"#
                        );
                    } else {
                        println!("Signature matches supplied tuple; freshness, trust and authorization not established.");
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","freshness_verified":false,"trusted":false,"authorized":false}}"#,
                            e.label()
                        );
                    } else {
                        eprintln!("Proof rejected: {}", e.label());
                    }
                    return Err(2);
                }
            }
        }
        ["policy", "default"] => {
            if json {
                println!(
                    r#"{{"schema":1,"certificate_ttl_seconds":900,"offline_ttl_seconds":0,"require_user_verification":true,"require_host_verification":true,"allow_agent_forwarding":false,"enforced":false}}"#
                );
            } else {
                print!("{}", policy::DEFAULT);
            }
        }
        ["policy", "check"] => {
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                cli_refusal(
                    json,
                    "invalid_bounded_input",
                    "Input rejected: expected bounded UTF-8 policy.",
                )
            })?;
            match policy::validate(&input) {
                Ok(p) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"valid_advisory_policy","certificate_ttl_seconds":{},"offline_ttl_seconds":{},"enforced":false,"authorized":false}}"#,
                            p.certificate_ttl_seconds, p.offline_ttl_seconds
                        );
                    } else {
                        println!("Valid advisory policy; not enforced or authorized.");
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","enforced":false,"authorized":false}}"#,
                            e.label()
                        );
                    } else {
                        eprintln!("Policy rejected: {}", e.label());
                    }
                    return Err(2);
                }
            }
        }
        ["device", "inspect"] | ["cert", "inspect"] => {
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                cli_refusal(
                    json,
                    "invalid_bounded_input",
                    "Input rejected: expected bounded public credential.",
                )
            })?;
            let kind = if parts[0] == "cert" {
                credential::Kind::Certificate
            } else {
                credential::Kind::Key
            };
            match credential::inspect(&input, kind) {
                Ok(r) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"parsed_public_credential","algorithm":"{}","security_key_format":{},"trusted":false,"authorized":false}}"#,
                            r.algorithm, r.security_key_format
                        );
                    } else {
                        println!("Parsed public credential: {} (security-key format: {}). Trust and authorization not established.",r.algorithm,r.security_key_format);
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            r#"{{"schema":1,"status":"{}","trusted":false,"authorized":false}}"#,
                            e.label()
                        );
                    } else {
                        eprintln!("Inspection rejected: {}", e.label());
                    }
                    return Err(2);
                }
            }
        }
        ["radar", "authorized-keys"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| radar_error(radar::Error::Input, json))?;
            let now = i64::try_from(radar_clock(json)?)
                .map_err(|_| radar_error(radar::Error::Unavailable, json))?;
            let report = radar::review(&input, now).map_err(|e| radar_error(e, json))?;
            radar_output(&report, "untrusted_stdin_authorized_keys", json);
        }
        ["radar", "compare-keys"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| radar_error(radar::Error::Input, json))?;
            let c = keycompare::compare(&input).map_err(|e| radar_error(e, json))?;
            comparison_output(&c, json);
        }
        ["radar", "certificates"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| radar_error(radar::Error::CertificateInput, json))?;
            let report = certificates::review(&input, radar_clock(json)?)
                .map_err(|e| radar_error(e, json))?;
            radar_output(&report, "untrusted_stdin_certificates", json);
        }
        ["radar", "known-hosts"] => {
            let input = bounded_input(io::stdin().lock())
                .map_err(|_| radar_error(radar::Error::HostInput, json))?;
            let report = knownhosts::review(&input).map_err(|e| radar_error(e, json))?;
            radar_output(&report, "untrusted_stdin_known_hosts", json);
        }
        ["audit", "ssh-config"] | ["migrate", "--dry-run"] => {
            let migration = parts[0] == "migrate";
            let input = bounded_input(io::stdin().lock()).map_err(|_| {
                cli_refusal(
                    json,
                    "invalid_bounded_input",
                    "Input rejected: expected bounded UTF-8 transcript (64 KiB maximum).",
                )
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
            if json {
                println!(
                    r#"{{"schema":1,"status":"invalid_command_or_arguments","authorized":false}}"#
                );
            } else {
                eprintln!("Unknown command or arguments. See --help.");
            }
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
