//! The same without the store.
fn main() {
    println!("{}", std::env::args().nth(1).unwrap_or_default().len());
}
