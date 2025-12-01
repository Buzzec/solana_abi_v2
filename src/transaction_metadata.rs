#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
use crate::ProgramResult;
use crate::volatile::Volatile;
use core::marker::PhantomData;
use core::slice;
use solana_address::Address;

#[derive(Debug, Clone)]
#[repr(C)]
pub struct TransactionMetadata {
    /// Key of the program which wrote to the return-data scratchpad most recently.
    pub last_return_program: Volatile<Address>,
    /// The return-data scratchpad, pointer portion.
    ///
    /// # Safety
    /// This field is required to point to a valid slice of bytes with length `len`.
    return_data_scratch_pad_ptr: Volatile<u64>,
    /// The return-data scratchpad, length portion.
    ///
    /// # Safety
    /// This field is required to be the length of the slice pointed to by `ptr`.
    return_data_scratch_pad_len: Volatile<u64>,
    /// The CPI scratchpad, pointer portion.
    ///
    /// # Safety
    /// This field is required to point to a valid slice of bytes with length `cpi_scratchpad_len`.
    cpi_scratchpad_ptr: Volatile<u64>,
    /// The CPI scratchpad, length portion.
    ///
    /// # Safety
    /// This field is required to be the length of the slice pointed to by `cpi_scratchpad_ptr`.
    cpi_scratchpad_len: Volatile<u64>,
    /// Index of current executing instruction.
    pub instruction_index: u64,
    /// Number of instructions in transaction.
    pub instruction_count: Volatile<u64>,
    /// The number of transaction accounts.
    pub transaction_accounts: u64,

    /// A marker to make this type !Sync.
    _phantom_not_sync: PhantomData<*mut ()>,
}
unsafe impl Send for TransactionMetadata {}
impl TransactionMetadata {
    /// Pointer to the transaction metadata.
    ///
    /// # Safety
    /// - This pointer is only valid on-chain because it relies on static mapped memory.
    pub const TRANSACTION_METADATA_PTR: *const TransactionMetadata =
        0x400000000usize as *const TransactionMetadata;

    /// Returns the transaction metadata.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_transaction_metadata() -> &'static TransactionMetadata {
        unsafe { &*Self::TRANSACTION_METADATA_PTR }
    }

    /// Returns a reference to the return data scratchpad.
    ///
    /// # Safety
    /// - No mutable references to the return data may be held while this reference is alive.
    pub unsafe fn return_data_scratchpad(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.return_data_scratch_pad_ptr.read() as *const u8,
                self.return_data_scratch_pad_ptr.read() as usize,
            )
        }
    }

    /// Returns a mutable reference to the return data scratchpad.
    ///
    /// # Safety
    /// - No other references to the return data may be held while this reference is alive.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn return_data_scratchpad_mut(&self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(
                self.return_data_scratch_pad_ptr.read() as *mut u8,
                self.return_data_scratch_pad_len.read() as usize,
            )
        }
    }

    /// Sets the length of the return data scratchpad.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No references to the return data may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_return_data_len(&self, len: u64) -> ProgramResult {
        use crate::syscalls::internal::set_buffer_length;

        unsafe { set_buffer_length(self.return_data_scratch_pad_ptr.read(), len) }
    }

    /// Sets the length of the return data scratchpad.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No checks are performed if the data length is correct for the iterator, so the length from
    ///   [`ExactSizeIterator::len`] must be correct.
    /// - No references to the return data may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_return_data<I>(&self, data: I) -> ProgramResult
    where
        I: IntoIterator<Item = u8>,
        I::IntoIter: ExactSizeIterator,
    {
        let data = data.into_iter();
        unsafe {
            self.set_return_data_len(data.len() as u64)?;
        }
        let return_data_ptr = self.return_data_scratch_pad_ptr.read() as *mut u8;
        for (i, byte) in data.enumerate() {
            unsafe {
                *return_data_ptr.wrapping_byte_add(i) = byte;
            }
        }

        Ok(())
    }

    /// Returns a reference to the CPI scratchpad.
    ///
    /// # Safety
    /// - No mutable references to the CPI scratchpad may be held while this reference is alive.
    pub unsafe fn cpi_scratchpad(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.cpi_scratchpad_ptr.read() as *const u8,
                self.cpi_scratchpad_len.read() as usize,
            )
        }
    }

    /// Returns a mutable reference to the CPI scratchpad.
    ///
    /// # Safety
    /// - No other references to the CPI scratchpad may be held while this reference is alive.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn cpi_scratchpad_mut(&self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(
                self.cpi_scratchpad_ptr.read() as *mut u8,
                self.cpi_scratchpad_len.read() as usize,
            )
        }
    }

    /// Sets the length of the CPI scratchpad.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No references to the CPI scratchpad may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_cpi_scratchpad_len(&self, len: u64) -> ProgramResult {
        use crate::syscalls::internal::set_buffer_length;

        unsafe { set_buffer_length(self.cpi_scratchpad_ptr.read(), len) }
    }

    /// Sets the length of the CPI scratchpad.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No checks are performed if the data length is correct for the iterator, so the length from
    ///   [`ExactSizeIterator::len`] must be correct.
    /// - No references to the CPI scratchpad may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_cpi_scratchpad<I>(&self, data: I) -> ProgramResult
    where
        I: IntoIterator<Item = u8>,
        I::IntoIter: ExactSizeIterator,
    {
        let data = data.into_iter();
        unsafe {
            self.set_cpi_scratchpad_len(data.len() as u64)?;
        }
        let cpi_scratchpad_ptr = self.cpi_scratchpad_ptr.read() as *mut u8;
        for (i, byte) in data.enumerate() {
            unsafe {
                *cpi_scratchpad_ptr.wrapping_byte_add(i) = byte;
            }
        }

        Ok(())
    }
}
