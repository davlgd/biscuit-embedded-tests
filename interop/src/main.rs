//! Exercise two trusted local test binaries on disposable, in-memory grants.
#![forbid(unsafe_code)]
use biscuit_auth::{
    Algorithm, AuthorizerBuilder, AuthorizerLimits, Biscuit, BlockBuilder, DeserializationLimits,
    PrivateKey, PublicKey,
    error::{FailedCheck, Logic, MatchedPolicy, Token},
    format::schema::{self, proof::Content},
};
use prost::Message;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX: usize = 8192;
const READ: &str = r#"check if operation("read");"#;
const RIGHTS: &str = r#"right("sensor", "read"); right("sensor", "record");"#;

// Reject-if selects the v1 signature format in the reference implementation.
// It leaves the only two operations used in this test unaffected.
const V1: &str = r#"reject if operation("erase");"#;
const INHERITED: &str = r#"check if operation("record");"#;

struct Case {
    name: &'static str,
    versions: &'static [u32],
    deny_read: bool,
}

const CASES: &[Case] = &[
    Case {
        name: "authority-v0",
        versions: &[0],
        deny_read: false,
    },
    Case {
        name: "authority-v1",
        versions: &[1],
        deny_read: false,
    },
    Case {
        name: "inherited",
        versions: &[0, 0],
        deny_read: true,
    },
    Case {
        name: "inherited-v1",
        versions: &[1, 1],
        deny_read: true,
    },
    Case {
        name: "mixed",
        versions: &[0, 1],
        deny_read: false,
    },
    Case {
        name: "seven",
        versions: &[1; 7],
        deny_read: false,
    },
];

fn issue(case: &Case, key: &PrivateKey) -> Biscuit {
    let builder = Biscuit::builder().code(RIGHTS).unwrap();
    let mut token = if case.versions[0] == 1 {
        builder.code(V1).unwrap()
    } else {
        builder
    }
    .build(key)
    .unwrap();
    for (i, &version) in case.versions.iter().enumerate().skip(1) {
        let code = if case.deny_read && i == 1 {
            INHERITED
        } else if version == 1 && case.versions[i - 1] == 0 {
            V1
        } else {
            r#"check if right("sensor", "read");"#
        };
        token = token
            .append(BlockBuilder::new().code(code).unwrap())
            .unwrap();
    }
    token
}

fn verify(bytes: &[u8], key: &PublicKey, sealed: bool) -> Option<Biscuit> {
    let mut limits = DeserializationLimits::allow_everything();
    limits.max_blocks = 8;
    limits.max_token_size = MAX;
    limits.allow_sealed_tokens = sealed;
    limits.allow_unsealed_tokens = !sealed;
    limits.allow_attenuations_with_external_signatures = false;
    limits.allowed_internal_signing_algorithms = Some([Algorithm::Ed25519].into());
    let token = Biscuit::from_with_limits(bytes, *key, &limits).ok()?;
    token.root_key_id().is_none().then_some(token)
}

// Inspect only the signed structure after official verification. Re-encoding
// rejects extra fields, duplicate proof alternatives and trailing bytes.
fn structure(raw: &[u8], sealed: bool) -> Vec<schema::SignedBlock> {
    let envelope = schema::Biscuit::decode(raw).unwrap();
    let canonical = Zeroizing::new(envelope.encode_to_vec());
    assert!(canonical.as_slice() == raw, "non-canonical envelope");
    match envelope.proof.content {
        Some(Content::NextSecret(bytes)) if !sealed => {
            assert_eq!(Zeroizing::new(bytes).len(), 32);
        }
        Some(Content::FinalSignature(bytes)) if sealed => assert_eq!(bytes.len(), 64),
        _ => panic!("wrong proof type"),
    }
    std::iter::once(envelope.authority)
        .chain(envelope.blocks)
        .collect()
}

// The authorizer is the only source of the operation fact. Require a matching
// allow policy plus the exact failing block, never an arbitrary error.
fn decision(token: &Biscuit, operation: &str, failure: Option<usize>) {
    let limits = AuthorizerLimits {
        max_time: Duration::from_secs(2),
        ..Default::default()
    };
    let code =
        format!(r#"operation("{operation}"); allow if operation($op), right("sensor", $op);"#);
    let mut auth = AuthorizerBuilder::new()
        .set_limits(limits)
        .code(code)
        .unwrap()
        .build(token)
        .unwrap();
    match (auth.authorize(), failure) {
        (Ok(0), None) => {}
        (
            Err(Token::FailedLogic(Logic::Unauthorized {
                policy: MatchedPolicy::Allow(0),
                checks,
            })),
            Some(at),
        ) if matches!(checks.as_slice(),
            [FailedCheck::Block(block)] if block.block_id as usize == at && block.check_id == 0
        ) => {}
        _ => panic!("unexpected {operation} decision or failing block"),
    }
}

fn check_child(
    raw: &[u8],
    key: &PublicKey,
    parent: &Biscuit,
    before: &[schema::SignedBlock],
    inherited: bool,
) {
    let token = verify(raw, key, true).expect("reference rejected sealed output");
    let after = structure(raw, true);
    let n = parent.block_count();
    assert_eq!(token.block_count(), n + 1);
    assert!(after.starts_with(before), "signed prefix changed");
    assert_eq!(after[n].version, Some(1));
    let next = &after[n].next_key;
    assert!(
        next.key != key.to_bytes() && before.iter().all(|b| b.next_key != *next),
        "repeated public key"
    );
    let source = token.print_block_source(n).unwrap();
    assert!(source.trim() == READ, "unexpected final Datalog");
    let ids = token.revocation_identifiers();
    let original = parent.revocation_identifiers();
    assert_eq!(original.len(), n);
    assert_eq!(ids.len(), n + 1);
    assert!(ids.starts_with(&original), "revocation prefix changed");
    assert_eq!(ids[n].len(), 64);
    assert!(!original.contains(&ids[n]), "duplicate revocation ID");
    decision(&token, "read", inherited.then_some(1));
    decision(&token, "record", Some(n));
}

fn invoke(path: &Path, root: &[u8], token: &[u8], success: bool) -> Zeroizing<Vec<u8>> {
    assert_eq!(root.len(), 32);
    assert!(token.len() <= MAX);
    let mut child = Command::new(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("could not launch adapter");
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let mut response = Zeroizing::new(Vec::with_capacity(MAX + 1));
    let status = thread::scope(|s| {
        let writer = s.spawn(move || {
            input.write_all(root)?;
            input.write_all(token)
        });
        let reader = s.spawn(|| output.take((MAX + 1) as u64).read_to_end(&mut response));
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("adapter timed out");
            }
            thread::sleep(Duration::from_millis(5));
        };
        writer.join().unwrap().expect("adapter input failed");
        reader.join().unwrap().expect("adapter output failed");
        status
    });
    assert!(
        status.code().is_some() && status.success() == success,
        "unexpected adapter exit"
    );
    assert!(
        response.len() <= MAX && response.is_empty() != success,
        "unexpected output length"
    );
    response
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    assert_eq!(args.len(), 2, "expected paths to C and Rust adapters");
    let paths = [Path::new(&args[0]), Path::new(&args[1])];
    assert_ne!(
        paths[0].canonicalize().unwrap(),
        paths[1].canonicalize().unwrap()
    );
    run(&paths);
}

fn run(paths: &[&Path]) {
    for case in CASES {
        let private = PrivateKey::new();
        let key = private.public();
        let raw = Zeroizing::new(issue(case, &private).to_vec().unwrap());
        let parent = verify(&raw, &key, false).unwrap();
        let before = structure(&raw, false);
        assert!(
            before
                .iter()
                .map(|b| b.version.unwrap_or_default())
                .eq(case.versions.iter().copied())
        );
        decision(&parent, "read", case.deny_read.then_some(1));
        decision(&parent, "record", None);
        let sealed = parent.seal().unwrap().to_vec().unwrap();
        let mut results = Vec::new();
        for path in paths {
            eprintln!("checking {} via {}", case.name, path.display());
            let response = invoke(path, &key.to_bytes(), &raw, true);
            check_child(&response, &key, &parent, &before, case.deny_read);
            assert!(!results.contains(&response), "expected independent outputs");
            results.push(response);
            invoke(path, &key.to_bytes(), &sealed, false);
        }
        println!("{}: {} adapters passed", case.name, paths.len());
    }
    let full = Case {
        name: "eight",
        versions: &[1; 8],
        deny_read: false,
    };
    let private = PrivateKey::new();
    let raw = Zeroizing::new(issue(&full, &private).to_vec().unwrap());
    assert_eq!(
        verify(&raw, &private.public(), false)
            .unwrap()
            .block_count(),
        8
    );
    for path in paths {
        invoke(path, &private.public().to_bytes(), &raw, false);
    }
    println!("full chain rejected");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a trusted local disposable-token adapter"]
    fn single_adapter() {
        let path = std::env::var_os("DELEGATE_BIN").expect("set DELEGATE_BIN");
        run(&[Path::new(&path)]);
    }

    #[test]
    #[should_panic(expected = "unexpected final Datalog")]
    fn legal_but_different_check() {
        let private = PrivateKey::new();
        let parent = issue(&CASES[1], &private);
        let before = structure(&Zeroizing::new(parent.to_vec().unwrap()), false);
        let child = parent
            .append(BlockBuilder::new().code(INHERITED).unwrap())
            .unwrap()
            .seal()
            .unwrap();
        check_child(
            &child.to_vec().unwrap(),
            &private.public(),
            &parent,
            &before,
            false,
        );
    }

    #[test]
    #[should_panic(expected = "signed prefix changed")]
    fn same_issuer_different_parent() {
        let private = PrivateKey::new();
        let parent = issue(&CASES[1], &private);
        let before = structure(&Zeroizing::new(parent.to_vec().unwrap()), false);
        let other = issue(&CASES[1], &private);
        let child = other
            .append(BlockBuilder::new().code(READ).unwrap())
            .unwrap()
            .seal()
            .unwrap();
        check_child(
            &child.to_vec().unwrap(),
            &private.public(),
            &parent,
            &before,
            false,
        );
    }

    #[test]
    fn official_parents() {
        for case in CASES {
            let private = PrivateKey::new();
            let original = issue(case, &private);
            let key = private.public();
            let bytes = Zeroizing::new(original.to_vec().unwrap());
            let token = verify(&bytes, &key, false).unwrap();
            let blocks = structure(&bytes, false);
            assert!(
                blocks
                    .iter()
                    .map(|b| b.version.unwrap_or_default())
                    .eq(case.versions.iter().copied())
            );
            decision(&token, "read", case.deny_read.then_some(1));
            decision(&token, "record", None);
            let child = token
                .append(BlockBuilder::new().code(READ).unwrap())
                .unwrap();
            let open = Zeroizing::new(child.to_vec().unwrap());
            assert!(verify(&open, &key, true).is_none());
            let sealed = child.seal().unwrap().to_vec().unwrap();
            assert!(verify(&sealed, &key, false).is_none());
            if case.versions.last() == Some(&1) {
                check_child(&sealed, &key, &token, &blocks, case.deny_read);
            }
        }
    }
}
