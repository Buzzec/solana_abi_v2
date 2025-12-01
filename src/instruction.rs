#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
use crate::transaction_metadata::TransactionMetadata;
use core::slice;

#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
#[repr(C)]
pub struct Instruction {
    /// Index in transaction of program account to be executed.
    pub program_index: u64,

    pub cpi_nesting_level: u32,
    /// Index of parent instruction ([`u32::MAX`] for top-level instructions).
    pub parent_instruction_index: u32,
    /// Reference to a slice of instruction accounts, pointer portion.
    ///
    /// # Safety
    /// - This field is required to point to a valid slice of `InstructionAccount`s with length `instruction_accounts_len`.
    instruction_account_ptr: u64,
    /// Reference to a slice of instruction accounts, length portion.
    ///
    /// # Safety
    /// - This field is required to be the length of the slice pointed to by `instruction_account_ptr`.
    instruction_accounts_len: u64,
    /// Reference to instruction data.
    ///
    /// # Safety
    /// - This field is required to point to a valid slice of bytes with length `instruction_data_len`.
    instruction_data_ptr: u64,
    /// Length of instruction data.
    ///
    /// # Safety
    /// - This field is required to be the length of the slice pointed to by `instruction_data_ptr`.
    instruction_data_len: u64,
}
impl Instruction {
    /// Pointer to the first instruction.
    ///
    /// # Safety
    /// - This pointer is only valid on-chain because it relies on static mapped memory.
    pub const INSTRUCTION_PTR: *const Instruction = 0x600000000usize as *const Instruction;

    /// Returns a slice of all instructions.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    /// - The [`TransactionMetadata::instruction_count`] field must be correct.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_instructions() -> &'static [Instruction] {
        unsafe {
            slice::from_raw_parts(
                Self::INSTRUCTION_PTR,
                TransactionMetadata::static_transaction_metadata()
                    .instruction_count
                    .read() as usize,
            )
        }
    }

    /// Returns the instruction at the given index.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    /// - The [`TransactionMetadata::instruction_count`] field must be correct.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_instruction(index: usize) -> Option<&'static Instruction> {
        unsafe {
            if index
                < TransactionMetadata::static_transaction_metadata()
                    .instruction_count
                    .read() as usize
            {
                Some(Self::static_instruction_unchecked(index))
            } else {
                None
            }
        }
    }

    /// Returns the instruction at the given index, without bound checking.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    /// - This assumes that the index is within bounds.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_instruction_unchecked(index: usize) -> &'static Instruction {
        unsafe { &*Self::INSTRUCTION_PTR.wrapping_add(index) }
    }

    /// Returns a slice of all instruction accounts.
    pub fn instruction_accounts(&self) -> &[InstructionAccount] {
        unsafe {
            slice::from_raw_parts(
                self.instruction_account_ptr as *const InstructionAccount,
                self.instruction_accounts_len as usize,
            )
        }
    }

    /// Returns the instruction account at the given index, or `None` if the index is out of bounds.
    pub fn instruction_account(&self, index: usize) -> Option<&InstructionAccount> {
        if index < self.instruction_accounts_len as usize {
            Some(unsafe { self.instruction_account_unchecked(index) })
        } else {
            None
        }
    }

    /// Returns the instruction account at the given index, without bound checking.
    ///
    /// # Safety
    /// This assumes that the index is within bounds.
    pub unsafe fn instruction_account_unchecked(&self, index: usize) -> &InstructionAccount {
        unsafe { &*(self.instruction_account_ptr as *const InstructionAccount).wrapping_add(index) }
    }

    /// Returns the instruction data.
    pub fn instruction_data(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.instruction_data_ptr as *const u8,
                self.instruction_data_len as usize,
            )
        }
    }

    /// Returns the pointer to the instruction data at the given index.
    ///
    /// # Safety
    /// The pointer is only valid on-chain because it relies on static mapped memory.
    pub const fn instruction_data_ptr_by_index(instruction_index: usize) -> *const u8 {
        const INSTRUCTION_PAYLOAD_PTR: *const u8 = 0x10900000000 as *const u8;
        const INSTRUCTION_PAYLOAD_OFFSET: usize = 0x100000000;

        INSTRUCTION_PAYLOAD_PTR.wrapping_byte_add(INSTRUCTION_PAYLOAD_OFFSET * instruction_index)
    }

    /// Returns the instruction data at the given index.
    ///
    /// # Safety
    /// This can only be called on-chain because it relies on static mapped memory.
    /// It also assumes that the index and length are within bounds/correct.
    pub unsafe fn instruction_data_by_index(
        instruction_index: usize,
        length: usize,
    ) -> &'static [u8] {
        let ptr = Self::instruction_data_ptr_by_index(instruction_index);

        unsafe { slice::from_raw_parts(ptr, length) }
    }
}

#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
#[repr(C)]
pub struct InstructionAccount {
    pub transaction_account_index: u16,
    pub signer: u8,
    pub writable: u8,
}
impl InstructionAccount {
    pub const INSTRUCTION_ACCOUNT_PTR: *const InstructionAccount =
        0x700000000usize as *const InstructionAccount;

    /// Returns the instruction account at the given index, without bound checking.
    ///
    /// # Safety
    /// This can only be called on-chain because it relies on static mapped memory.
    /// It also assumes that the indexes are within bounds.
    pub unsafe fn by_index_unchecked(
        instruction_index: usize,
        index: usize,
    ) -> &'static InstructionAccount {
        const INSTRUCTION_ACCOUNT_OFFSET: usize = 0x100000;
        unsafe {
            &*Self::INSTRUCTION_ACCOUNT_PTR
                .wrapping_byte_add(instruction_index * INSTRUCTION_ACCOUNT_OFFSET)
                .wrapping_add(index)
        }
    }
}
