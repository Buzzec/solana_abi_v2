use core::fmt::{Debug, Formatter};
use core::ptr;
use derive_more::From;

#[derive(From)]
#[repr(transparent)]
pub struct Volatile<T: Copy>(T);
impl<T: Copy> Volatile<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn read(&self) -> T {
        unsafe { ptr::read_volatile(&self.0) }
    }

    pub fn write(&mut self, value: T) {
        unsafe { ptr::write_volatile(&mut self.0, value) }
    }

    pub fn ptr(&self) -> *const T {
        &self.0 as *const T
    }

    pub fn ptr_mut(&mut self) -> *mut T {
        &mut self.0 as *mut T
    }
}
impl<T> Debug for Volatile<T>
where
    T: Copy + Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Volatile").field(&self.read()).finish()
    }
}
impl<T: Copy> Clone for Volatile<T> {
    fn clone(&self) -> Self {
        Self(self.read())
    }

    fn clone_from(&mut self, source: &Self) {
        self.write(source.read());
    }
}
