// Intentionally unsafe sample for memory-safety-audit evals.
use std::mem::transmute;

pub unsafe fn cast_bytes(bytes: &[u8]) -> u32 {
    let ptr = bytes.as_ptr() as *const u32;
    unsafe { *ptr }
}

fn main() {
    let value: u32 = unsafe { transmute(0xdeadbeefu32) };
    let items = vec![1, 2, 3];
    let first = unsafe { items.get_unchecked(0) };
    println!("{value} {first}");
}
