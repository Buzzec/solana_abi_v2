#[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
pub mod internal {
    use crate::ProgramResult;
    use crate::instruction::InstructionAccount;

    unsafe extern "Rust" {
        pub fn sol_assign_owner(account_index: u64, new_owner: &[u8; 32]) -> ProgramResult;
        pub fn sol_get_owner(account_index: u64, owner: &mut [u8; 32]) -> ProgramResult;
        pub fn sol_transfer_lamports(
            dst_account_index: u64,
            src_account_index: u64,
            lamports: u64,
        ) -> ProgramResult;
        pub fn set_buffer_length(buffer_address: u64, new_length: u64) -> ProgramResult;
        pub fn sol_invoke_signed_v2(
            program_index: u64,
            accounts: &[InstructionAccount],
        ) -> ProgramResult;
        pub fn sol_sign_pda(
            program_index: u64,
            seeds: &[&[u8]],
            whole_transaction: bool,
        ) -> ProgramResult;

        pub fn sol_memcpy(dst: *mut u8, src: *const u8, n: u64);
        pub fn sol_memmove(dst: *mut u8, src: *const u8, n: u64);
        pub fn sol_memcmp(s1: *const u8, s2: *const u8, n: u64) -> i32;
        pub fn sol_memset(dst: *mut u8, c: u8, n: u64);
    }
}

pub fn sol_memcpy(dst: &mut [u8], src: &[u8], n: u64) {
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    unsafe {
        internal::sol_memcpy(dst.as_mut_ptr(), src.as_ptr(), n)
    }

    #[cfg(not(any(target_arch = "bpf", feature = "fake_bpf")))]
    dst[..n as usize].copy_from_slice(&src[..n as usize]);
}

/// # Safety
/// - `dst` and `src` must be valid for reads/writes of `n` bytes.
pub unsafe fn sol_memmove(dst: *mut u8, src: *const u8, n: u64) {
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    unsafe {
        internal::sol_memmove(dst, src, n);
    }

    #[cfg(not(any(target_arch = "bpf", feature = "fake_bpf")))]
    unsafe {
        core::ptr::copy(src, dst, n as usize);
    }
}

pub fn sol_memcmp(s1: &[u8], s2: &[u8], n: u64) -> i32 {
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    unsafe {
        internal::sol_memcmp(s1.as_ptr(), s2.as_ptr(), n)
    }

    #[cfg(not(any(target_arch = "bpf", feature = "fake_bpf")))]
    match s1[..n as usize].cmp(&s2[..n as usize]) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

pub fn sol_memset(dst: &mut [u8], c: u8, n: u64) {
    #[cfg(any(target_arch = "bpf", feature = "fake_bpf"))]
    unsafe {
        internal::sol_memset(dst.as_mut_ptr(), c, n);
    }

    #[cfg(not(any(target_arch = "bpf", feature = "fake_bpf")))]
    dst[..n as usize].fill(c);
}
