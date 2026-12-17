use o4o2_drive::prefix::{Contract, Curve, HEADER, PROOF};
use ring::signature::{Ed25519KeyPair, KeyPair};
const VECTOR: &str = include_str!("vectors/prefix.txt");
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn seed(first: u8) -> Ed25519KeyPair {
    let bytes: [u8; 32] = std::array::from_fn(|i| first + i as u8);
    Ed25519KeyPair::from_seed_unchecked(&bytes).unwrap()
}
fn contract() -> Contract {
    let v = VECTOR;
    let h: Vec<_> = v.lines().next().unwrap().split(' ').map(unhex).collect();
    let c = Contract::bind(
        &h[0],
        &h[1].as_slice().try_into().unwrap(),
        h[2].as_slice().try_into().unwrap(),
        h[3].as_slice().try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(c.id().as_slice(), h[4]);
    c
}
#[test]
fn regenerate_webcrypto_transcript() {
    let c = contract();
    let (ca, su) = (seed(0), seed(32));
    let mut tx = c.sender(&su).unwrap();
    let mut rx = c.receiver(&ca).unwrap();
    let mut writes = 0;
    let mut count = 0;
    for line in VECTOR.lines().skip(1) {
        let r: Vec<_> = line.split(' ').collect();
        let (data, h, p) = (unhex(r[0]), unhex(r[1]), unhex(r[2]));
        assert_eq!(tx.capacity(), rx.capacity());
        assert!(data.len() <= tx.capacity());
        count += data.len();
        let header = tx.frame(&data, h[0] == 1).unwrap();
        assert_eq!(header.as_slice(), h);
        assert_eq!(tx.capacity(), 0);
        assert!(tx.frame(&data, false).is_err());
        let proof = rx
            .accept(&header, &data, |b, quote| {
                b == data && quote.count as usize == count
            })
            .unwrap();
        assert_eq!(proof.as_slice(), p);
        let from_sender = tx
            .acknowledge(&proof[101..], |q| {
                writes += 1;
                *q == proof
            })
            .unwrap();
        assert_eq!(from_sender, proof);
        let quote = c.inspect(&proof).unwrap();
        assert_eq!(quote.amount, r[3].parse::<u32>().unwrap());
        assert_eq!(quote.count as usize, count);
        for index in [0, 1, 4, 5, 36, 37, 100, 101, 164] {
            let mut changed = proof;
            changed[index] ^= 1;
            assert!(c.inspect(&changed).is_err());
        }
    }
    assert_eq!((writes, count), (4, 59));
    assert!(tx.frame(&[], true).is_err());
    assert!(tx.acknowledge(&[0; 64], |_| true).is_err());
    assert_eq!(rx.capacity(), 0);
}
#[test]
fn boundaries_and_refusals() {
    let c = contract();
    let (ca, su) = (seed(0), seed(32));
    assert!(c.sender(&ca).is_err());
    assert!(c.receiver(&su).is_err());
    assert!(c.inspect(&[0; PROOF + 1]).is_err());
    assert!(c.inspect(&[0; PROOF - 1]).is_err());
    for len in [0, 2, 17, 65537] {
        let mut tx = c.sender(&su).unwrap();
        assert!(tx.frame(&vec![1; len], false).is_err());
        assert_eq!(tx.capacity(), 0);
    }
    let mut tx = c.sender(&su).unwrap();
    let mut rx = c.receiver(&ca).unwrap();
    let h = tx.frame(&[], true).unwrap();
    let proof = rx.accept(&h, &[], |_, quote| quote.amount == 0).unwrap();
    assert!(tx.acknowledge(&proof[101..], |_| false).is_err());
    assert_eq!(tx.capacity(), 0);
    let mut rx = c.receiver(&ca).unwrap();
    assert!(
        rx.accept(&h, &[0], |_, _| panic!("invalid evidence reached approval"))
            .is_err()
    );
    assert!(rx.accept(&h, &[], |_, _| true).is_err());
    assert!(
        c.receiver(&ca)
            .unwrap()
            .accept(&[2; HEADER], &[], |_, _| true)
            .is_err()
    );
    let key: [u8; 32] = ca.public_key().as_ref().try_into().unwrap();
    assert!(Contract::bind(&[0; 36], &key, key, key).is_err());
}
#[test]
fn arithmetic_limits() {
    fn binary(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|a| a.to_be_bytes()).collect()
    }
    let m = u32::MAX;
    let wire = binary(&[1, 65536, 0, 31, m, 32, m, 1, 0]);
    let t = Curve::decode(&wire).unwrap();
    assert_eq!(t.required_loss(), 32);
    assert_eq!(t.amount(m, true).unwrap(), m);
    assert_eq!(t.cursor().unwrap().limit(), 1);
    let signed = binary(&[1, 1, 0, 0, 0, m, 1, m, 0x80000000]);
    assert_eq!(
        Curve::decode(&signed).unwrap().amount(1, true).unwrap(),
        0x7fffffff
    );
    for b in [
        binary(&[2, 1, 0, 0, 0, m, m, 1, 0]),
        binary(&[1, 1, 0, 0, 0, m, 2, m, 0]),
        binary(&[1, 1, 0, 0, m, m, 1, m, 1]),
        binary(&[1, 1, 0, 0, 0, m, 1, 1, 0xfffffffe]),
        binary(&[1, 1, 0, 32, 0, m, 1, 1, 0]),
        vec![0; 409],
    ] {
        assert!(Curve::decode(&b).is_err());
    }
}

#[test]
fn drop_in_buffered_drive_reply() {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    let c = contract();
    let (ca, su) = (seed(0), seed(32));
    let mut rx = c.receiver(&ca).unwrap();
    let body = [23; 59];
    let mut n = 0;
    let mut saved = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    let proof = {
        let mut task = pin!(c.send_buffered(
            &su,
            &body,
            async |head, part| {
                assert_eq!(part.as_ptr(), body[n..].as_ptr());
                n += part.len();
                let p = rx.accept(&head, part, |_, _| true)?;
                Ok(p[101..].try_into().unwrap())
            },
            async |p| {
                saved.push(p);
                Ok(())
            }
        ));
        match task.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(p)) => p,
            _ => panic!("reply should complete"),
        }
    };
    assert_eq!(n, 59);
    assert_eq!(saved.len(), 4);
    assert_eq!(Some(&proof), saved.last());
    assert!(c.inspect(&proof).unwrap().complete);
    let mut rx = c.receiver(&ca).unwrap();
    let mut calls = 0;
    {
        let mut rejected = pin!(c.send_buffered(
            &su,
            &body,
            async |head, part| {
                calls += 1;
                Ok(rx.accept(&head, part, |_, _| true)?[101..]
                    .try_into()
                    .unwrap())
            },
            async |_| Err(o4o2_drive::prefix::Error)
        ));
        assert!(matches!(
            rejected.as_mut().poll(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    assert_eq!(calls, 2);
}

#[test]
fn units_and_maximum_debit_have_different_dimensions() {
    for (floor, amount) in [(0, 18), (6, 17)] {
        let wire = [1u32, 1, floor, 0, 3, 18, 5, 3, 3, 9, 1, (-2i32) as u32]
            .map(u32::to_be_bytes)
            .concat();
        let curve = Curve::decode(&wire).unwrap();
        assert_eq!((curve.units(), curve.ceiling()), (9, amount));
    }
}
