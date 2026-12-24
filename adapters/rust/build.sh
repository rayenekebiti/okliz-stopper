# Runs in the jail. Standard library only: no Cargo, so no build scripts or other crates.
# The flags are those of `cargo build --release`: overflow wraps, and does not panic.
set -e
build="/tools/rust/bin/rustc --edition 2024 -C opt-level=3 -C codegen-units=1 -C strip=symbols -C linker=cc"
$build --crate-type rlib --crate-name sut -o libsut.rlib /src/lib.rs
{   # `a::b:f(X, Y)` in the interface becomes `"a::b:f" => call!(sut::a::b::f; X, Y),`
  echo 'fn dispatch(target: &str, args: Vec<V>, after: bool) -> Result<V, String> { match target {'
  sed -nE 's/\r$//; s/^ *([A-Za-z0-9_:]*[A-Za-z0-9_]):([A-Za-z0-9_]+)\((.*)\) *$/"\1:\2" => call!(args, after, sut::\1::\2; \3),/; s/, sut::lib::/, sut::/; /=>/p' /adapter/interface
  echo '_ => Err(format!("{target} is not in the interface file")) } }'
} > calls.rs
$build --extern sut=libsut.rlib --cap-lints allow -o out /adapter/main.rs
