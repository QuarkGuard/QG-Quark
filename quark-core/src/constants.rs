//! Parameters for the QG-Quark experimental block transformation.

/// Number of 32-bit words in the 256-bit state.
pub const WORDS: usize = 8;

/// Left-rotation count for each state word.
pub const ROTATIONS: [u32; WORDS] = [7, 13, 17, 23, 3, 29, 11, 19];

/// Preliminary number of rounds used by the current design.
pub const ROUNDS: usize = 24;

/// Weyl-sequence increment used by the key schedule.
pub const KEY_SCHEDULE_INCREMENT: u32 = 0x9E37_79B9;
