//! Expands a 256-bit master key into the round keys used by the block layer.
//! Round-key material is zeroized when the owning value is dropped.

use crate::constants::{KEY_SCHEDULE_INCREMENT, ROUNDS, WORDS};
use crate::round::{forward_round, State};
use zeroize::Zeroize;

/// Round-key storage with zeroization on drop.
pub(crate) struct RoundKeys(pub(crate) Vec<State>);

impl Drop for RoundKeys {
    fn drop(&mut self) {
        for round_key in &mut self.0 {
            round_key.zeroize();
        }
    }
}

/// Expands a 256-bit key into `ROUNDS + 1` round keys.
pub(crate) fn expand_key(mut master_key: State) -> RoundKeys {
    let mut round_keys = Vec::with_capacity(ROUNDS + 1);
    let mut state = master_key;
    master_key.zeroize();
    let mut c: u32 = KEY_SCHEDULE_INCREMENT;

    for _ in 0..=ROUNDS {
        for (index, word) in state.iter_mut().enumerate() {
            *word ^= c.wrapping_mul((index as u32) + 1);
        }
        forward_round(&mut state);
        round_keys.push(state);
        c = c.wrapping_add(KEY_SCHEDULE_INCREMENT);
    }

    state.zeroize();
    RoundKeys(round_keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_keys_produce_different_schedules() {
        let key_a: State = [1, 2, 3, 4, 5, 6, 7, 8];
        let key_b: State = [1, 2, 3, 4, 5, 6, 7, 9];
        let sched_a = expand_key(key_a);
        let sched_b = expand_key(key_b);
        assert_ne!(sched_a.0, sched_b.0, "related keys must yield different schedules");
    }

    #[test]
    fn schedule_has_correct_length() {
        let key: State = [0; WORDS];
        let sched = expand_key(key);
        assert_eq!(sched.0.len(), ROUNDS + 1);
    }

    #[test]
    fn single_bit_key_difference_diffuses_into_all_words_within_a_few_rounds() {
        let key_a: State = [0; WORDS];
        let mut key_b: State = [0; WORDS];
        key_b[0] = 1;

        let sched_a = expand_key(key_a);
        let sched_b = expand_key(key_b);

        let round_key_4_a = sched_a.0[3];
        let round_key_4_b = sched_b.0[3];

        let untouched: Vec<usize> = round_key_4_a
            .iter()
            .zip(round_key_4_b.iter())
            .enumerate()
            .filter_map(|(index, (left, right))| (left == right).then_some(index))
            .collect();
        assert!(
            untouched.is_empty(),
            "expected all 8 words of round_key[4] to differ, but words {untouched:?} matched — key schedule diffusion regression?"
        );
    }

    #[test]
    fn single_bit_key_difference_gives_near_50_percent_bit_avalanche() {
        let key_a: State = [0; WORDS];
        let mut key_b: State = [0; WORDS];
        key_b[3] = 1 << 15;

        let sched_a = expand_key(key_a);
        let sched_b = expand_key(key_b);

        let last_a = sched_a.0[ROUNDS];
        let last_b = sched_b.0[ROUNDS];

        let diff_bits: u32 = (0..WORDS).map(|i| (last_a[i] ^ last_b[i]).count_ones()).sum();
        assert!(
            (88..=168).contains(&diff_bits),
            "expected near-50% avalanche in final round key, got {diff_bits}/256 differing bits"
        );
    }
}
