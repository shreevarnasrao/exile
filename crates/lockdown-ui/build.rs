//! Compile ui/lockdown.slint at build time. No system packages: slint-build is pure Rust.

fn main() {
    slint_build::compile("ui/lockdown.slint").expect("ui/lockdown.slint compiles");
}
