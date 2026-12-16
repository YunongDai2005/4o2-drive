use o4o2_drive::rotation::*;

const LOTS: [Lot; 7] = [
    (0, 0, 9),
    (1, 1, 9),
    (1, 0, 0),
    (2, 2, 9),
    (2, 1, 0),
    (3, 3, 9),
    (3, 2, 0),
];
const OFFERS: [Offer; 3] = [(1, 2), (3, 4), (5, 6)];
const CALLS: [Binding; 5] = [
    (0, 3, 1, &[0, 1, 2]),
    (0, 0, 1, &[]),
    (2, 0, 1, &[]),
    (4, 1, 1, &[]),
    (6, 2, 1, &[]),
];

#[test]
fn atomic_exchange_and_restore() {
    let mut b = Book::new(&LOTS, &OFFERS, &CALLS).unwrap();
    assert_eq!(b.packed_bytes(), 76);
    let mut saved = vec![];
    let permit = b
        .admit(0, 0, 1, |s| {
            saved = s.to_vec();
            true
        })
        .unwrap();
    assert!(b.admit(0, 0, 1, |_| panic!()).is_err());
    assert_eq!(permit.dispatch(|o, v, p, s| (o, v, p, s)), (0, 3, 1, 0));
    assert_eq!(saved, [8, 8, 1, 8, 1, 8, 1, 1, 0, 0, 0]);
    let mut r = Book::restore(&LOTS, &OFFERS, &CALLS, &saved).unwrap();
    assert_eq!(r.image(), saved);
    assert!(r.admit(1, 0, 1, |_| panic!()).is_err());
    assert!(r.admit(1, 1, 1, |_| true).is_ok());
    saved[0] = 9;
    assert!(Book::restore(&LOTS, &OFFERS, &CALLS, &saved).is_err());
}

#[test]
fn fail_closed() {
    let mut b = Book::new(&LOTS, &OFFERS, &CALLS).unwrap();
    assert!(matches!(b.admit(0, 0, 1, |_| false), Err(Error::Storage)));
    assert!(matches!(b.admit(0, 1, 1, |_| true), Err(Error::Storage)));
    assert!(Book::new(&LOTS, &OFFERS, &[(0, 3, 1, &[2, 1, 0])]).is_err());
    assert!(Book::new(&LOTS, &[(0, 1)], &[]).is_err());
    assert!(Book::new(&LOTS, &OFFERS, &[(0, 3, 0, &[0, 1, 2])]).is_err());
    assert!(Book::new(&[(1, 1, u32::MAX), (1, 2, 1)], &[], &[]).is_err());
    assert!(Book::new(&[(1, 1, u32::MAX), (2, 1, 1)], &[], &[]).is_err());
    assert!(Book::new(&[(1, 1, 1), (1, 1, 0)], &[], &[]).is_err());
    let mut edge = Book::new(
        &[(0, 0, u32::MAX)],
        &[],
        &[(0, 0, 0x7fffffff, &[]), (0, 0, 1, &[])],
    )
    .unwrap();
    for s in [0, 0x7fffffff] {
        assert!(edge.admit(0, s, 0x7fffffff, |_| true).is_ok());
    }
    assert!(edge.admit(1, u32::MAX - 1, 1, |_| true).is_ok());
    assert!(edge.admit(1, u32::MAX, 1, |_| panic!()).is_err());
}

#[test]
fn matching_and_guest() {
    let mut b = Book::new(&LOTS, &OFFERS, &CALLS).unwrap();
    assert_eq!(
        match_path(&LOTS, &OFFERS, b.image(), 0, 3, 9),
        Some(vec![0, 1, 2])
    );
    assert_eq!(match_path(&LOTS, &OFFERS, b.image(), 0, 0, 9), Some(vec![]));
    for seq in 0..9 {
        b.admit(0, seq, 1, |_| true)
            .unwrap()
            .dispatch(|_, _, _, _| ());
    }
    assert!(match_path(&LOTS, &OFFERS, b.image(), 0, 3, 1).is_none());
    assert_eq!(b.image(), [0, 0, 9, 0, 9, 0, 9, 9, 0, 0, 0]);
    assert_eq!(guest(&[&[0, 0], &[255, 255]], &[245, 245]), Some(1));
    assert_eq!(guest(&[&[0]], &[245, 245]), None);
}
