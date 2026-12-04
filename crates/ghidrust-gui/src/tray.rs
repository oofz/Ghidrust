//! Tray flyout labels - source of truth if toast actions expire.

pub const ALLOW_ONCE: &str = "Allow once";
pub const ALWAYS_ALLOW: &str = "Always allow this program";
pub const QUARANTINE: &str = "Quarantine";

pub fn flyout_actions() -> [&'static str; 3] {
    [ALLOW_ONCE, ALWAYS_ALLOW, QUARANTINE]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_actions() {
        let a = flyout_actions();
        assert_eq!(a[0], ALLOW_ONCE);
        assert_eq!(a[2], QUARANTINE);
    }
}
