set -e
cd /tmp
echo 'fn main() {}' > check.rs
/tools/rust/bin/rustc --edition 2024 -C linker=cc -o check check.rs
./check
