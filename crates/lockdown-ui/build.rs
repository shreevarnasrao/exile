//! Compile ui/lockdown.slint at build time. No system packages: slint-build is pure Rust.
//! The "fluent" style is fixed (UX round 1): the widget look is the same on Windows and Linux,
//! so the screenshots and the tab order do not drift per desktop theme.

fn main() {
    slint_build::compile_with_config(
        "ui/lockdown.slint",
        slint_build::CompilerConfiguration::new().with_style("fluent".to_string()),
    )
    .expect("ui/lockdown.slint compiles");
}
