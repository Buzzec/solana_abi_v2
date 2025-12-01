#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod account_metadata;
pub mod instruction;
pub mod syscalls;
pub mod transaction_metadata;
pub mod volatile;

use solana_instruction_error::InstructionError;

pub type ProgramResult<T = ()> = Result<T, InstructionError>;
