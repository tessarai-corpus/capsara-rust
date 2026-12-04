//! UTC time in milliseconds since the Unix epoch: RFC 3339 parsing, minute rounding and
//! JavaScript `toISOString()` output.
//!
//! Only RFC 3339 date-times are accepted, the one form the server checks and every SDK shares:
//! `YYYY-MM-DDTHH:mm:ss`, an optional fraction, and an explicit UTC offset of `Z` or `+HH:mm` /
//! `-HH:mm`. No date-only forms, no missing seconds, no local time, no lowercase `t`/`z`, no
//! surrounding whitespace.

use std::time::{SystemTime, UNIX_EPOCH};

/// The sentence every date error ends with; shared text in the parity fixture.
pub(crate) const RFC3339_RULE: &str = "Use an RFC 3339 date-time with seconds and an explicit UTC offset (Z or +hh:mm/-hh:mm), for example 2030-01-01T00:00:00.000Z.";

/// Milliseconds in one day, as a float for the expiration-window arithmetic.
pub(crate) const DAY_MS: f64 = 86_400_000.0;

const MS_PER_SECOND: i64 = 1_000;
const MS_PER_MINUTE: i64 = 60_000;
const MS_PER_HOUR: i64 = 3_600_000;
const MS_PER_DAY: i64 = 86_400_000;

/// Milliseconds since the Unix epoch, now.
pub(crate) fn now_ms() -> i64 {
    system_time_ms(SystemTime::now()).unwrap_or(0)
}

/// Milliseconds since the Unix epoch of a `SystemTime`, negative before the epoch; `None` when
/// out of range.
pub(crate) fn system_time_ms(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).ok(),
        Err(before) => i64::try_from(before.duration().as_millis())
            .ok()
            .and_then(|ms| 0i64.checked_sub(ms)),
    }
}

/// Zeroes the seconds and milliseconds, as `setSeconds(0, 0)` does.
pub(crate) const fn floor_to_minute(ms: i64) -> i64 {
    match ms.div_euclid(MS_PER_MINUTE).checked_mul(MS_PER_MINUTE) {
        Some(floored) => floored,
        None => ms,
    }
}

/// Reads exactly `count` ASCII digits from the front of `text`.
fn digits(text: &str, count: usize) -> Option<(i64, &str)> {
    let (head, rest) = text.split_at_checked(count)?;
    if head.len() != count || !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((head.parse().ok()?, rest))
}

/// Strips a leading `prefix` character.
fn skip(text: &str, prefix: char) -> Option<&str> {
    text.strip_prefix(prefix)
}

/// Days in `month` of `year`.
const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let year_of_era = year.checked_sub(era.checked_mul(400)?)?;
    let shifted_month = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .div_euclid(5)
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.div_euclid(4))?
        .checked_sub(year_of_era.div_euclid(100))?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

/// The civil date of a day count since 1970-01-01 (Howard Hinnant's algorithm).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days.saturating_add(719_468);
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.saturating_sub(era.saturating_mul(146_097));
    let year_of_era = day_of_era
        .saturating_sub(day_of_era.div_euclid(1460))
        .saturating_add(day_of_era.div_euclid(36_524))
        .saturating_sub(day_of_era.div_euclid(146_096))
        .div_euclid(365);
    let year = year_of_era.saturating_add(era.saturating_mul(400));
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era.div_euclid(4))
            .saturating_sub(year_of_era.div_euclid(100)),
    );
    let shifted_month = day_of_year
        .saturating_mul(5)
        .saturating_add(2)
        .div_euclid(153);
    let day = day_of_year
        .saturating_sub(
            shifted_month
                .saturating_mul(153)
                .saturating_add(2)
                .div_euclid(5),
        )
        .saturating_add(1);
    let month = if shifted_month < 10 {
        shifted_month.saturating_add(3)
    } else {
        shifted_month.saturating_sub(9)
    };
    let year = if month <= 2 {
        year.saturating_add(1)
    } else {
        year
    };
    (year, month, day)
}

/// Parses an RFC 3339 date-time (`YYYY-MM-DDTHH:mm:ss`, optional fraction, `Z` or `±HH:mm`) to
/// milliseconds since the epoch; `None` when the text is any other form or a field is out of
/// range (month 13, February 30, hour 24, second 60, offset 24:00). Fractions beyond
/// milliseconds are truncated.
pub(crate) fn parse_date_ms(text: &str) -> Option<i64> {
    let (year, rest) = digits(text, 4)?;
    let (month, rest) = digits(skip(rest, '-')?, 2)?;
    let (day, rest) = digits(skip(rest, '-')?, 2)?;
    let (hour, rest) = digits(skip(rest, 'T')?, 2)?;
    let (minute, rest) = digits(skip(rest, ':')?, 2)?;
    let (second, rest) = digits(skip(rest, ':')?, 2)?;
    let (millis, rest) = match skip(rest, '.') {
        Some(after) => {
            let count = after.bytes().take_while(u8::is_ascii_digit).count();
            if count == 0 {
                return None;
            }
            let fraction = after.get(..count)?;
            let rest = after.get(count..)?;
            let mut padded: String = fraction.chars().take(3).collect();
            while padded.len() < 3 {
                padded.push('0');
            }
            (padded.parse::<i64>().ok()?, rest)
        }
        None => (0, rest),
    };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let offset_ms = match rest {
        "Z" => 0,
        zone => {
            let sign = match zone.chars().next()? {
                '+' => 1,
                '-' => -1,
                _ => return None,
            };
            let (zone_hour, after) = digits(zone.get(1..)?, 2)?;
            let (zone_minute, after) = digits(skip(after, ':')?, 2)?;
            if !after.is_empty() || zone_hour > 23 || zone_minute > 59 {
                return None;
            }
            zone_hour
                .checked_mul(MS_PER_HOUR)?
                .checked_add(zone_minute.checked_mul(MS_PER_MINUTE)?)?
                .checked_mul(sign)?
        }
    };

    let days = days_from_civil(year, month, day)?;
    days.checked_mul(MS_PER_DAY)?
        .checked_add(hour.checked_mul(MS_PER_HOUR)?)?
        .checked_add(minute.checked_mul(MS_PER_MINUTE)?)?
        .checked_add(second.checked_mul(MS_PER_SECOND)?)?
        .checked_add(millis)?
        .checked_sub(offset_ms)
}

/// The month number of an English three-letter month abbreviation, case-insensitively.
fn month_number(name: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let lower = name.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|month| *month == lower)
        .and_then(|index| i64::try_from(index).ok())
        .map(|index| index.saturating_add(1))
}

/// Parses `HH:MM:SS` or `HH:MM`.
fn parse_clock(text: &str) -> Option<(i64, i64, i64)> {
    let mut parts = text.split(':');
    let hour: i64 = parts.next()?.parse().ok()?;
    let minute: i64 = parts.next()?.parse().ok()?;
    let second: i64 = match parts.next() {
        Some(second) => second.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

/// Parses an HTTP-date (`Retry-After`) to milliseconds since the epoch: IMF-fixdate
/// (`Wed, 21 Oct 2015 07:28:00 GMT`), RFC 850 (`Wednesday, 21-Oct-15 07:28:00 GMT`) and asctime
/// (`Wed Oct 21 07:28:00 2015`). The zone is read as UTC. `None` for anything else.
pub(crate) fn parse_http_date_ms(text: &str) -> Option<i64> {
    let tokens: Vec<&str> = text
        .split([' ', ',', '\t'])
        .filter(|token| !token.is_empty())
        .collect();
    let (day, month, year, clock) = match tokens.as_slice() {
        // IMF-fixdate: Wed 21 Oct 2015 07:28:00 GMT
        [_weekday, day, month, year, clock, zone]
            if zone.eq_ignore_ascii_case("GMT") || zone.eq_ignore_ascii_case("UTC") =>
        {
            (
                day.parse::<i64>().ok()?,
                month_number(month)?,
                year.parse::<i64>().ok()?,
                *clock,
            )
        }
        // RFC 850: Wednesday 21-Oct-15 07:28:00 GMT
        [_weekday, date, clock, zone]
            if zone.eq_ignore_ascii_case("GMT") || zone.eq_ignore_ascii_case("UTC") =>
        {
            let mut parts = date.split('-');
            let day: i64 = parts.next()?.parse().ok()?;
            let month = month_number(parts.next()?)?;
            let year_text = parts.next()?;
            let mut year: i64 = year_text.parse().ok()?;
            if year_text.len() == 2 {
                year = year.saturating_add(if year < 70 { 2000 } else { 1900 });
            }
            (day, month, year, *clock)
        }
        // asctime: Wed Oct 21 07:28:00 2015
        [_weekday, month, day, clock, year] => (
            day.parse::<i64>().ok()?,
            month_number(month)?,
            year.parse::<i64>().ok()?,
            *clock,
        ),
        _ => return None,
    };
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let (hour, minute, second) = parse_clock(clock)?;
    days_from_civil(year, month, day)?
        .checked_mul(MS_PER_DAY)?
        .checked_add(hour.checked_mul(MS_PER_HOUR)?)?
        .checked_add(minute.checked_mul(MS_PER_MINUTE)?)?
        .checked_add(second.checked_mul(MS_PER_SECOND)?)
}

/// Formats milliseconds since the epoch as `toISOString()` does: `YYYY-MM-DDTHH:mm:ss.sssZ`,
/// with a six-digit signed year outside 0000-9999.
pub(crate) fn format_iso_ms(ms: i64) -> String {
    let days = ms.div_euclid(MS_PER_DAY);
    let ms_of_day = ms.rem_euclid(MS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = ms_of_day.div_euclid(MS_PER_HOUR);
    let minute = ms_of_day.rem_euclid(MS_PER_HOUR).div_euclid(MS_PER_MINUTE);
    let second = ms_of_day
        .rem_euclid(MS_PER_MINUTE)
        .div_euclid(MS_PER_SECOND);
    let millis = ms_of_day.rem_euclid(MS_PER_SECOND);
    let year_text = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else if year < 0 {
        format!("-{:06}", year.saturating_neg())
    } else {
        format!("+{year:06}")
    };
    format!("{year_text}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
// reason: test code opts back into unwrap and plain arithmetic
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{floor_to_minute, format_iso_ms, now_ms, parse_date_ms, system_time_ms};

    #[test]
    fn parses_rfc_3339_date_times() {
        assert_eq!(parse_date_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            parse_date_ms("2030-01-01T10:20:30.400Z"),
            Some(1_893_493_230_400)
        );
        assert_eq!(
            parse_date_ms("2027-12-31T23:59:00Z"),
            Some(1_830_297_540_000)
        );
        assert_eq!(
            parse_date_ms("2025-06-15T14:22:33Z"),
            Some(1_749_997_353_000)
        );
        assert_eq!(
            parse_date_ms("2025-12-01T10:30:45.123Z"),
            Some(1_764_585_045_123)
        );
        assert_eq!(
            parse_date_ms("2035-01-01T00:00:00.000Z"),
            Some(2_051_222_400_000)
        );
        assert_eq!(
            parse_date_ms("2035-01-01T01:00:00+01:00"),
            Some(2_051_222_400_000)
        );
        assert_eq!(
            parse_date_ms("2034-12-31T19:00:00-05:00"),
            Some(2_051_222_400_000)
        );
        assert_eq!(
            parse_date_ms("2035-01-01T00:00:00+00:00"),
            Some(2_051_222_400_000)
        );
        assert_eq!(
            parse_date_ms("2035-01-01T00:00:00.1Z"),
            Some(2_051_222_400_100)
        );
        assert_eq!(
            parse_date_ms("2035-01-01T00:00:00.123456Z"),
            Some(2_051_222_400_123)
        );
        assert_eq!(
            parse_date_ms("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000),
            "leap day"
        );
        assert_eq!(parse_date_ms("1969-12-31T23:59:59.999Z"), Some(-1));
        assert_eq!(
            parse_date_ms("0001-01-01T00:00:00Z"),
            Some(-62_135_596_800_000)
        );
        assert_eq!(
            parse_date_ms("9999-12-31T23:59:59.999Z"),
            Some(253_402_300_799_999)
        );
    }

    #[test]
    fn rejects_text_that_is_not_an_rfc_3339_date_time() {
        for text in [
            "",
            "not a date",
            "20350101",
            "2035-1-1",
            "2035-13-01T00:00:00Z",
            "2035-00-10T00:00:00Z",
            "2035-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2035-01-01T24:00:00Z",
            "2035-01-01T00:60:00Z",
            "2035-01-01T00:00:60Z",
            "2035-01-01T00:00:00.Z",
            "2035-01-01T00:00:00+0100",
            "2035-01-01T00:00:00+01",
            "2035-01-01T00:00:00+25:00",
            "2035-01-01T00:00:00+01:60",
            "2035-01-01X",
            "2035-01-01T00:00:00Zjunk",
            "2035-01-01 00:00:00Z",
            "Jan 1, 2035",
            "2035-01T00:00Z-01",
            // JavaScript `Date` forms that are not RFC 3339: date-only, no seconds, no zone,
            // expanded years, whitespace, lowercase separators
            "2035-01-01",
            "2035-01",
            "2035",
            "2035-01-01T00:00Z",
            "2035-01-01T00:00",
            "2035-01-01T00:00:00",
            "2035-01-01T00:00:00.000",
            "+002035-01-01T00:00:00.000Z",
            "-000001-12-31T23:59:59.999Z",
            "  2035-01-01T00:00:00Z  ",
            "2035-01-01T00:00:00Z ",
            "2035-01-01t00:00:00Z",
            "2035-01-01T00:00:00z",
            "1700000000",
        ] {
            assert_eq!(parse_date_ms(text), None, "{text:?}");
        }
    }

    #[test]
    fn formats_like_to_iso_string() {
        assert_eq!(format_iso_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_iso_ms(1_893_493_230_400), "2030-01-01T10:20:30.400Z");
        assert_eq!(format_iso_ms(2_051_222_400_000), "2035-01-01T00:00:00.000Z");
        assert_eq!(format_iso_ms(1_709_164_800_000), "2024-02-29T00:00:00.000Z");
        assert_eq!(format_iso_ms(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(
            format_iso_ms(253_402_300_799_999),
            "9999-12-31T23:59:59.999Z"
        );
        assert_eq!(
            format_iso_ms(253_402_300_800_000),
            "+010000-01-01T00:00:00.000Z"
        );
        assert_eq!(
            format_iso_ms(-62_167_219_200_001),
            "-000001-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn parse_and_format_round_trip_across_a_range_of_days() {
        // Years 0000 to 9999: RFC 3339 has four-digit years, so the expanded six-digit years
        // `format_iso_ms` writes outside that range do not parse back
        for day in (-719_000i64..2_932_000).step_by(2_467) {
            let ms = day * 86_400_000 + 45_296_789;
            let text = format_iso_ms(ms);
            assert_eq!(parse_date_ms(&text), Some(ms), "{text}");
        }
    }

    #[test]
    fn minute_rounding_drops_seconds_and_milliseconds() {
        assert_eq!(
            format_iso_ms(floor_to_minute(1_893_493_230_400)),
            "2030-01-01T10:20:00.000Z"
        );
        assert_eq!(floor_to_minute(0), 0);
        assert_eq!(floor_to_minute(59_999), 0);
        assert_eq!(floor_to_minute(60_000), 60_000);
        assert_eq!(floor_to_minute(-1), -60_000);
    }

    #[test]
    fn http_dates_parse_in_the_three_rfc_7231_forms() {
        let expected = Some(1_445_412_480_000);
        assert_eq!(
            super::parse_http_date_ms("Wed, 21 Oct 2015 07:28:00 GMT"),
            expected
        );
        assert_eq!(
            super::parse_http_date_ms("Wednesday, 21-Oct-15 07:28:00 GMT"),
            expected
        );
        assert_eq!(
            super::parse_http_date_ms("Wed Oct 21 07:28:00 2015"),
            expected
        );
        assert_eq!(
            super::parse_http_date_ms("Wed, 21 Oct 2015 07:28:00 UTC"),
            expected
        );
        assert_eq!(
            super::parse_http_date_ms("wed, 21 oct 2015 07:28:00 gmt"),
            expected
        );
        for text in [
            "",
            "120",
            "Wed, 32 Oct 2015 07:28:00 GMT",
            "Wed, 21 Foo 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 25:00:00 GMT",
            "Wed, 21 Oct 2015 07:28:00 PST",
            "2015-10-21T07:28:00Z",
        ] {
            assert_eq!(super::parse_http_date_ms(text), None, "{text:?}");
        }
    }

    #[test]
    fn system_time_converts_both_sides_of_the_epoch() {
        assert_eq!(system_time_ms(UNIX_EPOCH), Some(0));
        assert_eq!(
            system_time_ms(UNIX_EPOCH + Duration::from_millis(1_500)),
            Some(1_500)
        );
        assert_eq!(
            system_time_ms(UNIX_EPOCH - Duration::from_millis(1_500)),
            Some(-1_500)
        );
        assert!(now_ms() > 1_700_000_000_000);
    }
}
