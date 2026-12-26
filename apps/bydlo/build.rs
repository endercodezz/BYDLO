fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        const ICON: &str = "../../ui/assets/bydlo.ico";
        println!("cargo:rerun-if-changed={ICON}");
        winresource::WindowsResource::new()
            .set_icon(ICON)
            .compile_for("bydlo")?;
    }
    // Debug builds keep element ids for the layout tests (ElementHandle);
    // release builds stay without them.
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("../../ui/translations")
        .with_debug_info(std::env::var("PROFILE").as_deref() == Ok("debug"));
    // The compiler recurses once per message of the status text. The main thread of Windows has
    // only 1 MB of stack for that.
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || slint_build::compile_with_config("desktop.slint", config))?
        .join()
        .map_err(|_| "the Slint compiler panicked")??;
    Ok(())
}
