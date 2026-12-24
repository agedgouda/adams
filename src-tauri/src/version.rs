//! Lenient version handling that works across Composer, npm and Cargo.

/// Numeric parts, then whether it is a full release (which sorts after a pre-release).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u64; 4], bool);

impl Version {
    pub fn parse(s: &str) -> Self {
        let s = s.trim().trim_start_matches(['v', 'V', '=']);
        let s = s.split('+').next().unwrap_or(s);
        let (numbers, pre) = s.split_once('-').map_or((s, false), |(n, _)| (n, true));
        let mut parts = [0; 4];
        for (slot, part) in parts.iter_mut().zip(numbers.split('.')) {
            *slot = part.parse().unwrap_or(0);
        }
        Self(parts, !pre)
    }
}

/// Whether an update may break callers. For 0.x versions the minor number
/// counts as the major one, as Composer, npm and Cargo all treat it.
pub fn is_major(from: &str, to: &str) -> bool {
    let (a, b) = (Version::parse(from).0, Version::parse(to).0);
    a[0] != b[0] || (a[0] == 0 && a[1] != b[1])
}

/// Given affected ranges such as ">=7.0,<7.19.1|>=8.0,<8.8.1", returns the end
/// of the range that holds `current`: the first version that is not affected.
pub fn fix_from_affected(ranges: &str, current: &str) -> Option<String> {
    let current = Version::parse(current);
    for range in ranges.split('|').filter(|r| !r.trim().is_empty()) {
        // "< 1.0" and "<1.0" are both used.
        let range = range.replace("= ", "=").replace("< ", "<").replace("> ", ">");
        let mut inside = true;
        let mut fix = None;
        for part in range.split([',', ' ']).filter(|p| !p.is_empty()) {
            if let Some(v) = part.strip_prefix(">=") {
                inside &= current >= Version::parse(v);
            } else if let Some(v) = part.strip_prefix('>') {
                inside &= current > Version::parse(v);
            } else if let Some(v) = part.strip_prefix("<=") {
                inside &= current <= Version::parse(v);
            } else if let Some(v) = part.strip_prefix('<') {
                inside &= current < Version::parse(v);
                fix = Some(v.to_string());
            } else {
                inside &= current == Version::parse(part);
            }
        }
        if inside {
            return fix;
        }
    }
    None
}

/// Given patched requirements such as [">=1.2.3", "^0.9.4"], returns the
/// lowest patched version above `current`.
pub fn fix_from_patched(patched: &[String], current: &str) -> Option<String> {
    let current = Version::parse(current);
    patched
        .iter()
        .filter_map(|r| r.split(',').next())
        .map(|r| r.trim().trim_start_matches(['>', '=', '^', '~', ' ']).to_string())
        .filter(|v| Version::parse(v) > current)
        .min_by_key(|v| Version::parse(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_versions() {
        assert!(Version::parse("1.10.0") > Version::parse("v1.9"));
        assert!(Version::parse("2.0.0-rc.1") < Version::parse("2.0.0"));
        assert_eq!(Version::parse("v1.2"), Version::parse("1.2.0+build"));
    }

    #[test]
    fn spots_majors() {
        assert!(is_major("1.9.0", "2.0.0"));
        assert!(is_major("0.4.1", "0.5.0"));
        assert!(!is_major("0.4.1", "0.4.2"));
        assert!(!is_major("v1.2.0", "1.9.0"));
    }

    #[test]
    fn finds_fixes() {
        let composer = ">=7.0.0,<7.19.1|>=8.0.0,<8.8.1";
        assert_eq!(fix_from_affected(composer, "8.1.0").as_deref(), Some("8.8.1"));
        assert_eq!(fix_from_affected(composer, "7.4.0").as_deref(), Some("7.19.1"));
        assert_eq!(fix_from_affected(composer, "9.0.0"), None);
        assert_eq!(fix_from_affected(">=3.7.0 <4.17.19", "4.17.15").as_deref(), Some("4.17.19"));
        assert_eq!(fix_from_affected(">= 1.0 < 1.5 || >= 2.0 < 2.2", "2.1").as_deref(), Some("2.2"));
        assert_eq!(fix_from_affected(">=4.0.0 <=4.17.23", "4.17.15"), None);
        let patched = [">=1.4.0".to_string(), "^0.9.4".into(), ">=1.2.5, <1.3".into()];
        assert_eq!(fix_from_patched(&patched, "1.2.0").as_deref(), Some("1.2.5"));
        assert_eq!(fix_from_patched(&[], "1.0.0"), None);
    }
}
