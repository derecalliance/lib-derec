use super::*;

#[test]
fn u32_accepts_exactly_the_integers_in_range() {
    assert_eq!(u32_from_f64(0.0, "epoch"), Ok(0));
    assert_eq!(u32_from_f64(4_294_967_295.0, "epoch"), Ok(u32::MAX));
    for bad in [-1.0, -0.5, 1.5, 4_294_967_296.0, f64::NAN, f64::INFINITY] {
        let err = u32_from_f64(bad, "epoch").expect_err("refused");
        assert!(err.starts_with("epoch "), "{bad}: {err}");
    }
}

#[test]
fn u64_accepts_exactly_the_integers_in_range() {
    assert_eq!(u64_from_i128(0, "channel_id"), Ok(0));
    assert_eq!(
        u64_from_i128(i128::from(u64::MAX), "channel_id"),
        Ok(u64::MAX)
    );
    for bad in [-1, i128::from(u64::MAX) + 1] {
        let err = u64_from_i128(bad, "channel_id").expect_err("refused");
        assert!(err.starts_with("channel_id "), "{bad}: {err}");
    }
}

#[test]
fn i32_accepts_exactly_the_integers_in_range() {
    assert_eq!(i32_from_f64(-1.0, "kind"), Ok(-1));
    assert_eq!(i32_from_f64(f64::from(i32::MIN), "kind"), Ok(i32::MIN));
    assert_eq!(i32_from_f64(f64::from(i32::MAX), "kind"), Ok(i32::MAX));
    for bad in [1.5, 2_147_483_648.0, -2_147_483_649.0, f64::NAN] {
        let err = i32_from_f64(bad, "kind").expect_err("refused");
        assert!(err.starts_with("kind "), "{bad}: {err}");
    }
}
