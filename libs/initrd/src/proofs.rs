use super::number;

#[kani::proof]
#[kani::unwind(14)]
fn octal_fields_never_overflow() {
    let field: [u8; 12] = kani::any();
    if let Ok(value) = number(&field) {
        assert!(value < 1 << 36);
    }
}
