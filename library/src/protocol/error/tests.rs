use super::*;
use derec_proto::StatusEnum;

#[test]
fn refusal_maps_to_status_and_memo() {
    assert_eq!(Refusal::TooFrequent.status(), StatusEnum::TooFrequent);
    assert_eq!(
        Refusal::TooFrequent.memo(),
        "refused by the helper: too frequent"
    );

    assert_eq!(
        Refusal::SizeLimitExceeded.status(),
        StatusEnum::SizeLimitExceeded
    );
    assert_eq!(
        Refusal::SizeLimitExceeded.memo(),
        "refused by the helper: size limit exceeded"
    );

    assert_eq!(Refusal::Rejected.status(), StatusEnum::Rejected);
    assert_eq!(Refusal::Rejected.memo(), "refused by the helper");
}
