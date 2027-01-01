//! Reversible round function operating on eight 32-bit state words.
//! The implementation is experimental and has not been cryptographically
//! analyzed. The inverse is tested for functional correctness only.

use crate::constants::{ROTATIONS, WORDS};

/// Eight-word internal state.
pub type State = [u32; WORDS];

#[inline]
fn sum_layer(state: &mut State) {
    state[0] = state[0].wrapping_add(state[1]);
    state[2] = state[2].wrapping_add(state[3]);
    state[4] = state[4].wrapping_add(state[5]);
    state[6] = state[6].wrapping_add(state[7]);
}

#[inline]
fn inverse_sum_layer(state: &mut State) {
    state[0] = state[0].wrapping_sub(state[1]);
    state[2] = state[2].wrapping_sub(state[3]);
    state[4] = state[4].wrapping_sub(state[5]);
    state[6] = state[6].wrapping_sub(state[7]);
}

/// Applies the chained XOR diffusion layer.
#[inline]
fn cross_xor_layer(state: &mut State) {
    state[6] ^= state[0];
    state[4] ^= state[6];
    state[2] ^= state[4];
    state[0] ^= state[2];
}

#[inline]
fn inverse_cross_xor_layer(state: &mut State) {
    state[0] ^= state[2];
    state[2] ^= state[4];
    state[4] ^= state[6];
    state[6] ^= state[0];
}

#[inline]
fn rotation_layer(state: &mut State) {
    for (word, rotation) in state.iter_mut().zip(ROTATIONS) {
        *word = word.rotate_left(rotation);
    }
}

#[inline]
fn inverse_rotation_layer(state: &mut State) {
    for (word, rotation) in state.iter_mut().zip(ROTATIONS) {
        *word = word.rotate_right(rotation);
    }
}

#[inline]
fn permutation_layer(state: &mut State) {
    state.rotate_left(1);
}

#[inline]
fn inverse_permutation_layer(state: &mut State) {
    state.rotate_right(1);
}

#[inline]
/// Applies one forward round.
pub fn forward_round(state: &mut State) {
    sum_layer(state);
    cross_xor_layer(state);
    rotation_layer(state);
    permutation_layer(state);
}

#[inline]
/// Applies the exact inverse of one forward round.
pub fn inverse_round(state: &mut State) {
    inverse_permutation_layer(state);
    inverse_rotation_layer(state);
    inverse_cross_xor_layer(state);
    inverse_sum_layer(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_is_invertible() {
        let original: State = [
            0x1234_5678, 0x9ABC_DEF0, 0x0F0F_0F0F, 0xF0F0_F0F0, 0xDEAD_BEEF, 0xCAFE_BABE,
            0x1111_2222, 0x3333_4444,
        ];
        let mut state = original;
        forward_round(&mut state);
        assert_ne!(state, original, "round must change the state");
        inverse_round(&mut state);
        assert_eq!(state, original, "inverse_round must undo forward_round exactly");
    }

    #[test]
    fn round_is_invertible_across_many_random_states() {
        let mut seed: u64 = 0x243F_6A88_85A3_08D3;
        for _ in 0..1000 {
            let mut original: State = [0; WORDS];
            for w in original.iter_mut() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *w = seed as u32;
            }
            let mut state = original;
            forward_round(&mut state);
            inverse_round(&mut state);
            assert_eq!(state, original);
        }
    }

    #[test]
    fn single_bit_flip_changes_many_bits_after_several_rounds() {
        let base: State = [0; WORDS];
        let mut flipped: State = [0; WORDS];
        flipped[0] = 1;

        let mut a = base;
        let mut b = flipped;
        for _ in 0..8 {
            forward_round(&mut a);
            forward_round(&mut b);
        }

        let diff_bits: u32 = a
            .iter()
            .zip(b.iter())
            .map(|(left, right)| (*left ^ *right).count_ones())
            .sum();
        assert!(
            diff_bits > 80,
            "expected near-full avalanche after 8 rounds, got {diff_bits}/256 differing bits"
        );
    }

    #[test]
    fn permutation_layer_reaches_all_words_within_word_count_rounds() {
        let base: State = [0; WORDS];
        let mut flipped: State = [0; WORDS];
        flipped[1] = 1;

        let mut a = base;
        let mut b = flipped;
        for _ in 0..WORDS {
            forward_round(&mut a);
            forward_round(&mut b);
        }

        let untouched: Vec<usize> = a
            .iter()
            .zip(b.iter())
            .enumerate()
            .filter_map(|(index, (left, right))| (left == right).then_some(index))
            .collect();
        assert!(
            untouched.is_empty(),
            "expected all words to be affected after {WORDS} rounds, but words {untouched:?} were untouched — permutation_layer regression?"
        );
    }
}
