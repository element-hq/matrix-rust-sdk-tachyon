//! Times: strings that sort in a room's canonical order and can always be
//! minted between two neighbours, so an event's time never changes when a
//! late event lands before it.
//!
//! This is fractional indexing as Figma uses it, ported from rocicorp's
//! `fractional-indexing` (CC0): a key is an integer part, whose first
//! character gives its length (`a`-`z` for non-negative, `A`-`Z` for
//! negative), then a base-62 fraction with no trailing zero. Appending
//! after the last key just increments its integer part, so keys stay short
//! for the common case.

const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const ZERO: u8 = DIGITS[0];
const LAST: u8 = DIGITS[DIGITS.len() - 1];
/// The smallest integer part; nothing can be minted before it.
const SMALLEST: &[u8] = b"A00000000000000000000000000";

fn digit(c: u8) -> usize {
    DIGITS.iter().position(|d| *d == c).expect("time digits are base 62")
}

/// A time strictly between `a` and `b` (either end open), which must be
/// valid times with `a < b`.
pub fn between(a: Option<&str>, b: Option<&str>) -> String {
    let key = key_between(a.map(str::as_bytes), b.map(str::as_bytes));
    String::from_utf8(key).expect("times are ASCII")
}

fn key_between(a: Option<&[u8]>, b: Option<&[u8]>) -> Vec<u8> {
    if let (Some(a), Some(b)) = (a, b) {
        assert!(a < b, "times out of order");
    }
    match (a, b) {
        (None, None) => vec![b'a', ZERO],
        (None, Some(b)) => {
            let (ib, fb) = b.split_at(integer_len(b[0]));
            if ib == SMALLEST {
                return [ib, &midpoint(&[], Some(fb))].concat();
            }
            if ib < b {
                return ib.to_vec();
            }
            decrement(ib).expect("time too small to precede")
        }
        (Some(a), None) => {
            let (ia, fa) = a.split_at(integer_len(a[0]));
            increment(ia).unwrap_or_else(|| [ia, &midpoint(fa, None)].concat())
        }
        (Some(a), Some(b)) => {
            let (ia, fa) = a.split_at(integer_len(a[0]));
            let (ib, fb) = b.split_at(integer_len(b[0]));
            if ia == ib {
                return [ia, &midpoint(fa, Some(fb))].concat();
            }
            let i = increment(ia).expect("integer below another can be incremented");
            if i.as_slice() < b { i } else { [ia, &midpoint(fa, None)].concat() }
        }
    }
}

/// A fraction strictly between fractions `a` and `b` (open above if `None`).
fn midpoint(a: &[u8], b: Option<&[u8]>) -> Vec<u8> {
    if let Some(b) = b {
        // Strip the common prefix, padding `a` with zeros.
        let n = (0..b.len()).take_while(|&i| a.get(i).copied().unwrap_or(ZERO) == b[i]).count();
        if n > 0 {
            let rest = midpoint(a.get(n..).unwrap_or(&[]), Some(&b[n..]));
            return [&b[..n], &rest].concat();
        }
    }
    let da = a.first().map_or(0, |c| digit(*c));
    let db = b.map_or(DIGITS.len(), |b| digit(b[0]));
    if db - da > 1 {
        return vec![DIGITS[(da + db).div_ceil(2)]];
    }
    // Consecutive first digits.
    match b {
        Some(b) if b.len() > 1 => vec![b[0]],
        _ => [&[DIGITS[da]][..], &midpoint(a.get(1..).unwrap_or(&[]), None)].concat(),
    }
}

fn integer_len(head: u8) -> usize {
    match head {
        b'a'..=b'z' => usize::from(head - b'a') + 2,
        b'A'..=b'Z' => usize::from(b'Z' - head) + 2,
        _ => panic!("invalid time head {head}"),
    }
}

fn increment(x: &[u8]) -> Option<Vec<u8>> {
    let (head, mut digits) = (x[0], x[1..].to_vec());
    for d in digits.iter_mut().rev() {
        if *d == LAST {
            *d = ZERO;
        } else {
            *d = DIGITS[digit(*d) + 1];
            return Some([&[head][..], &digits].concat());
        }
    }
    // Carried out of every digit: the integer part grows (or shrinks, if
    // negative).
    match head {
        b'Z' => Some(vec![b'a', ZERO]),
        b'z' => None,
        _ => {
            let head = head + 1;
            if head > b'a' {
                digits.push(ZERO);
            } else {
                digits.pop();
            }
            Some([&[head][..], &digits].concat())
        }
    }
}

fn decrement(x: &[u8]) -> Option<Vec<u8>> {
    let (head, mut digits) = (x[0], x[1..].to_vec());
    for d in digits.iter_mut().rev() {
        if *d == ZERO {
            *d = LAST;
        } else {
            *d = DIGITS[digit(*d) - 1];
            return Some([&[head][..], &digits].concat());
        }
    }
    match head {
        b'a' => Some(vec![b'Z', LAST]),
        b'A' => None,
        _ => {
            let head = head - 1;
            if head < b'Z' {
                digits.push(LAST);
            } else {
                digits.pop();
            }
            Some([&[head][..], &digits].concat())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::between;

    #[test]
    fn appending_counts_up_and_stays_short() {
        let mut last = between(None, None);
        assert_eq!(last, "a0");
        let mut seen = vec![last.clone()];
        for _ in 0..5_000 {
            let next = between(Some(&last), None);
            assert!(next > last);
            seen.push(next.clone());
            last = next;
        }
        assert_eq!(&seen[1..4], ["a1", "a2", "a3"]);
        assert!(last.len() <= 4, "{last}");
    }

    #[test]
    fn known_keys() {
        assert_eq!(between(None, Some("a0")), "Zz");
        assert_eq!(between(Some("a0"), Some("a1")), "a0V");
        assert_eq!(between(Some("a0"), Some("a0V")), "a0G");
        assert_eq!(between(Some("Zz"), Some("a0")), "ZzV");
        assert_eq!(between(Some("az"), None), "b00");
        assert_eq!(between(Some("a0V"), Some("a1")), "a0l");
    }

    #[test]
    fn random_inserts_keep_order() {
        let mut keys = vec![between(None, None)];
        let mut seed = 7u64;
        for _ in 0..3_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let i = (seed >> 33) as usize % (keys.len() + 1);
            let key = between(
                i.checked_sub(1).map(|j| keys[j].as_str()),
                keys.get(i).map(String::as_str),
            );
            keys.insert(i, key);
        }
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        // Never a trailing zero in the fraction: `a0V0` and `a0V` would be
        // the same point.
        assert!(keys.iter().all(|k| !k[super::integer_len(k.as_bytes()[0])..].ends_with('0')));
    }
}
