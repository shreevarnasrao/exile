//! Compile ui/exile.slint at build time. No system packages: slint-build is pure Rust.
//! The "fluent" style is fixed (UX round 1): the widget look is the same on Windows and Linux,
//! so the screenshots and the tab order do not drift per desktop theme.

fn main() {
    slint_build::compile_with_config(
        "ui/exile.slint",
        slint_build::CompilerConfiguration::new().with_style("fluent".to_string()),
    )
    .expect("ui/exile.slint compiles");
    // The padlock icon of exile.exe (Explorer, the Start menu, the taskbar) on Windows.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=exile.rc");
        println!("cargo:rerun-if-changed=../../packaging/windows/exile.ico");
        embed_resource::compile("exile.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("exile.rc compiles");
    }
}
