#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
use crate::ProgramResult;
use crate::syscalls::internal::set_buffer_length;
#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
use crate::transaction_metadata::TransactionMetadata;
use crate::volatile::Volatile;
#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
use core::slice;
use solana_address::Address;

#[derive(Clone, Debug)]
#[repr(C)]
pub struct AccountMetadata {
    pub key: Address,
    /// Owner of the account.
    ///
    /// This field was originally proposed to be volatile but would require excess copies for owner
    /// checks. Instead, the [`sol_get_owner`](crate::syscalls::internal::sol_get_owner) syscall is
    /// used to check the owner.
    pub owner: Address,
    pub lamports: Volatile<u64>,
    /// Pointer to the account data.
    ///
    /// # Safety
    /// - This field is required to point to a valid slice of bytes with length `account_payload_len`.
    account_payload_ptr: u64,
    /// Length of the account data.
    ///
    /// # Safety
    /// - This field is required to be the length of the slice pointed to by `account_payload_ptr`.
    account_payload_len: Volatile<u64>,
}

impl AccountMetadata {
    /// Pointer to the first account metadata.
    ///
    /// # Safety
    /// - This pointer is only valid on-chain because it relies on static mapped memory.
    pub const ACCOUNT_METADATA_PTR: *const AccountMetadata =
        0x500000000usize as *const AccountMetadata;

    /// Creates a new account metadata.
    pub fn new(key: Address, owner: Address, lamports: u64, account_payload: &mut [u8]) -> Self {
        Self {
            key,
            owner,
            lamports: Volatile::new(lamports),
            account_payload_ptr: account_payload.as_ptr() as u64,
            account_payload_len: Volatile::new(account_payload.len() as u64),
        }
    }

    /// Creates a new account metadata from raw pointers.
    ///
    /// # Safety
    /// - `account_payload_ptr` must point to a valid slice of bytes with length `account_payload_len`.
    pub unsafe fn from_raw(
        key: Address,
        owner: Address,
        lamports: u64,
        account_payload_ptr: u64,
        account_payload_len: u64,
    ) -> Self {
        Self {
            key,
            owner,
            lamports: Volatile::new(lamports),
            account_payload_ptr,
            account_payload_len: Volatile::new(account_payload_len),
        }
    }

    /// Returns a slice of all account metadata.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_account_metadata_slice() -> &'static [AccountMetadata] {
        unsafe {
            slice::from_raw_parts(
                Self::ACCOUNT_METADATA_PTR,
                TransactionMetadata::static_transaction_metadata().transaction_accounts as usize,
            )
        }
    }

    /// Returns the account metadata at the given index.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn static_account_metadata(index: usize) -> Option<&'static AccountMetadata> {
        unsafe {
            if index
                < TransactionMetadata::static_transaction_metadata().transaction_accounts as usize
            {
                Some(Self::account_metadata_unchecked(index))
            } else {
                None
            }
        }
    }

    /// Returns the account metadata at the given index, without bound checking.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on static mapped memory.
    /// - This assumes that the index is within bounds.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn account_metadata_unchecked(index: usize) -> &'static AccountMetadata {
        unsafe { &*Self::ACCOUNT_METADATA_PTR.wrapping_add(index) }
    }

    /// Returns the account payload.
    ///
    /// # Safety
    /// - This assumes that the account payload pointer and length are correct.
    /// - No mutable references to the account payload may be held while this reference is alive.
    pub unsafe fn account_payload(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                self.account_payload_ptr as *const u8,
                self.account_payload_len.read() as usize,
            )
        }
    }

    /// Returns a mutable reference to the account payload.
    ///
    /// # Safety
    /// - This assumes that the account payload pointer and length are correct.
    /// - No other references to the account payload may be held while this reference is alive.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn account_payload_mut(&self) -> &mut [u8] {
        unsafe {
            slice::from_raw_parts_mut(
                self.account_payload_ptr as *mut u8,
                self.account_payload_len.read() as usize,
            )
        }
    }

    /// Sets the length of the account payload.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No references to the account payload may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_account_payload_len(&self, len: u64) -> ProgramResult {
        unsafe { set_buffer_length(self.account_payload_ptr, len) }
    }

    /// Sets the account payload.
    ///
    /// # Safety
    /// - This can only be called on-chain because it relies on the syscall `set_buffer_length`.
    /// - No checks are performed if the data length is correct for the iterator, so the length from
    ///   [`ExactSizeIterator::len`] must be correct.
    /// - No references to the account payload may be held across this call.
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    pub unsafe fn set_account_payload<I>(&self, data: I) -> ProgramResult
    where
        I: IntoIterator<Item = u8>,
        I::IntoIter: ExactSizeIterator,
    {
        let data = data.into_iter();
        unsafe {
            self.set_account_payload_len(data.len() as u64)?;
        }
        let account_payload_ptr = self.account_payload_ptr as *mut u8;
        for (i, byte) in data.enumerate() {
            unsafe {
                *account_payload_ptr.wrapping_byte_add(i) = byte;
            }
        }

        Ok(())
    }
}
