//! Checked UTC calendar formatting for values that cross a process boundary.
//!
//! Kept free of egress and credential concepts so both the allowance report and
//! the guest credential placeholders format dates with the same checked rule.

/// RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) for a representable four-digit year.
/// `None` for years outside 0000..=9999 or arithmetic overflow.
pub(crate) fn rfc3339_utc_ms(ms: i64) -> Option<String> {
    let seconds = ms.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let extra = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let (h, m, s) = (extra / 3_600, (extra % 3_600) / 60, extra % 60);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z"
    ))
}

/// Howard Hinnant's `civil_from_days`, so the reports and placeholders need no
/// calendar crate.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_known_instants_and_boundaries() {
        assert_eq!(rfc3339_utc_ms(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            rfc3339_utc_ms(4_102_444_800_000).as_deref(),
            Some("2100-01-01T00:00:00Z")
        );
        // 2024-02-29T12:34:56Z = 1709210096000 ms.
        assert_eq!(
            rfc3339_utc_ms(1_709_210_096_000).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        // Pre-1970, in range.
        assert_eq!(
            rfc3339_utc_ms(-1_000).as_deref(),
            Some("1969-12-31T23:59:59Z")
        );
        // 9999-12-31T23:59:59Z is the last representable second.
        let max = 253_402_300_799_000i64;
        assert_eq!(rfc3339_utc_ms(max).as_deref(), Some("9999-12-31T23:59:59Z"));
        assert_eq!(rfc3339_utc_ms(max + 1_000), None);
        // Year 0000 is the lower boundary; one second earlier is year -1.
        let min = -62_167_219_200_000i64;
        assert_eq!(rfc3339_utc_ms(min).as_deref(), Some("0000-01-01T00:00:00Z"));
        assert_eq!(rfc3339_utc_ms(min - 1_000), None);
    }

    #[test]
    fn truncates_milliseconds_and_never_panics_on_extremes() {
        assert_eq!(
            rfc3339_utc_ms(1_999).as_deref(),
            Some("1970-01-01T00:00:01Z")
        );
        assert_eq!(rfc3339_utc_ms(i64::MIN), None);
        assert_eq!(rfc3339_utc_ms(i64::MAX), None);
    }
}
