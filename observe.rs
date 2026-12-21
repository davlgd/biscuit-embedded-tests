//! Host adapter built as a temporary binary of biscuit-embedded.
#![forbid(unsafe_code)]
use biscuit_embedded::{Predicate as P, Query as Q, Term::*, *};
use std::io::{self, Read};

const CASES: &[(usize, Request<'static, 'static>)] = include!("requests.rs.inc");

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let (n, original) = &CASES[args[2].parse::<usize>().unwrap()];
    assert_eq!(*n, args[3].parse::<usize>().unwrap());
    let mut input = io::stdin().lock();
    let mut root = [0; 32];
    input.read_exact(&mut root).unwrap();
    let mut id = [[0; 64]];
    let mut scratch = [0; MAX_TOKEN + 256];
    let mut space = &mut scratch[..];
    let mut revoked: &[[u8; 64]] = &[];
    let mut request = Request { ..*original };
    match args[1].as_str() {
        "revoke" => {
            input.read_exact(&mut id[0]).unwrap();
            revoked = &id;
        }
        "scratch" => space = &mut space[..1],
        "work" => request.max_steps = 1,
        "base" => {}
        _ => panic!("unknown mode"),
    }
    let mut token = [0; MAX_TOKEN + 1];
    let mut size = 0;
    while size < token.len() {
        let read = input.read(&mut token[size..]).unwrap();
        if read == 0 {
            break;
        }
        size += read;
    }
    assert!((1..=MAX_TOKEN).contains(&size));
    let decision =
        Workspace::new().decide(&token[..size], Root::new(&root), revoked, space, &request);
    let allowed = match decision {
        Ok(Decision::Allow { policy }) => Some(policy),
        _ => None,
    };
    assert_eq!(Decision::allowed_policy(decision), allowed);
    let label = match decision {
        Ok(Decision::Allow { policy }) => {
            println!("allow/{policy}");
            return;
        }
        Ok(Decision::FailedCheck { .. }) => "unauthorized",
        Err(Error::Signature) => "signature",
        Err(Error::Malformed | Error::Symbol) => "format",
        Err(Error::Unbound) => "invalid_block_rule",
        Err(Error::Expression) => "expression",
        Err(Error::Revoked) => "revoked",
        Err(Error::Work) => "limit",
        Err(Error::Scratch) => "scratch",
        Err(Error::Unsupported) => "unsupported_language",
        Err(Error::Algorithm) => "unsupported_algorithm",
        other => panic!("Unexpected Rust result {other:?}"),
    };
    println!("{label}");
}
