use o4o2_drive::q1::{self, Book, Denied, Store, mark};
use ring::signature::Ed25519KeyPair;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Vector {
    policy: String,
    sha256: String,
    proof: String,
    seal: Vec<String>,
    initial: Vec<u64>,
    residual: Vec<u64>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// Stand-in for an atomic host transaction. Unprovisioned rows are denied.
#[derive(Default)]
struct Rows(HashMap<Book, Vec<u8>>);

impl Store for Rows {
    fn edit(
        &mut self,
        key: Book,
        apply: impl FnOnce(&mut [u8]) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        let row = self.0.get_mut(&key).ok_or(Denied)?;
        let mut next = row.clone();
        apply(&mut next)?;
        *row = next;
        Ok(())
    }
}

#[test]
fn webcrypto_range_proof_and_partial_stops() {
    let v: Vector = serde_json::from_str(include_str!("vectors/q1.json")).unwrap();
    let raw = unhex(&v.policy);
    let p = q1::pin(&raw).unwrap();
    assert_eq!(p.id().as_slice(), unhex(&v.sha256));
    let proof = unhex(&v.proof);
    let reports: Vec<_> = v.seal.iter().map(|x| unhex(x)).collect();
    let refs: Vec<_> = reports.iter().map(Vec::as_slice).collect();
    let (outputs, states, space) = p.sizes();
    let (mut out, mut dp, mut msg) = (vec![0; outputs], vec![0; states], vec![0; space]);
    p.exposure(&[], &mut out, &mut dp, &mut msg).unwrap();
    assert_eq!(out, v.initial);
    p.exposure(&refs[..2], &mut out, &mut dp, &mut msg).unwrap();
    // Missing witness 2 remains live for all 17 ticks. When 0 is faulty,
    // route 2 can cost (2,3) on all ticks, plus route 0 (1,4) on 15.
    assert_eq!(out, [49, 111, 49, 77, 60, 60]);
    p.exposure(&refs, &mut out, &mut dp, &mut msg).unwrap();
    assert_eq!(out, v.residual);
    assert!(
        p.exposure(&[refs[0], refs[0]], &mut out, &mut dp, &mut msg)
            .is_err()
    );
    assert!(p.exposure(&refs, &mut out, &mut dp[..1], &mut msg).is_err());
    let page = q1::page(&p, 0, &[70; 32], &proof).unwrap();
    assert_eq!(page.bounds(), (2, 17));
    assert!(q1::page(&p, 1, &[70; 32], &proof).is_err());
    assert!(q1::page(&p, 0, &[71; 32], &proof).is_err());
    for i in 0..raw.len() {
        assert!(q1::pin(&raw[..i]).is_err())
    }
    for i in 0..proof.len() {
        let mut bad = proof.clone();
        bad[i] ^= 1;
        assert!(q1::page(&p, 0, &[70; 32], &bad).is_err());
        assert!(q1::page(&p, 0, &[70; 32], &proof[..i]).is_err());
    }
    for i in 0..refs[0].len() {
        let mut bad = reports[0].clone();
        bad[i] ^= 1;
        assert!(p.exposure(&[&bad], &mut out, &mut dp, &mut msg).is_err());
    }

    let mut db = Rows::default();
    assert!(page.take(&mut db, 2, 3).is_err());
    db.0.insert(Book::Executor(p.id(), 0), vec![0; p.row_size()]);
    for (i, seal) in reports.iter().enumerate() {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[i as u8 + 1; 32]).unwrap();
        db.0.insert(Book::Witness(p.id(), i as u8), vec![0; p.row_size()]);
        if i < 2 {
            let vote = p.vote(&mut db, i, &proof[..5]).unwrap();
            assert_eq!(pair.sign(&vote).as_ref(), &proof[5 + i * 64..69 + i * 64]);
            assert!(p.vote(&mut db, i, &proof[..5]).is_err());
        }
        p.stop(&mut db, i, &mut msg).unwrap();
        assert_eq!(&msg[36..], &seal[..4]);
        assert_eq!(pair.sign(&msg).as_ref(), &seal[4..]);
        assert!(
            p.vote(&mut db, i, &[if i == 2 { 1 } else { 0 }, 0, 0, 0, 1])
                .is_err()
        );
    }
    assert!(page.take(&mut db, 1, 2).is_err());
    page.take(&mut db, 2, 10).unwrap();
    assert!(page.take(&mut db, 9, 11).is_err());
    let mut credit = q1::Credit::prepay(&page, &mut db, 10, 17).unwrap();
    for _ in 0..7 {
        credit.admit().unwrap()
    }
    assert!(credit.admit().is_err());
    assert!(page.take(&mut db, 10, 11).is_err());
}

#[test]
fn every_small_overlap_is_atomic() {
    for t in 1usize..=10 {
        for s in 0..(1u32 << t) {
            for a in 0..t {
                for b in a + 1..=t {
                    let mask = (1u32 << b) - (1u32 << a);
                    let mut row = [0, s as u8, (s >> 8) as u8];
                    let ok = mark(&mut row[..1 + t.div_ceil(8)], t, a, b).is_ok();
                    assert_eq!(ok, s & mask == 0);
                    assert_eq!(
                        row[1] as u32 + 256 * row[2] as u32,
                        if ok { s | mask } else { s }
                    );
                }
            }
        }
    }
}
