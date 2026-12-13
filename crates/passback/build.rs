// Embeds build facts without timestamps or paths, so release builds stay reproducible.
fn main() {
    println!(
        "cargo:rustc-env=PASSBACK_TARGET={}",
        std::env::var("TARGET").unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=PASSBACK_PROFILE={}",
        std::env::var("PROFILE").unwrap_or_default()
    );
    let commit = std::env::var("PASSBACK_GIT_COMMIT").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=PASSBACK_GIT_COMMIT={commit}");
    println!("cargo:rerun-if-env-changed=PASSBACK_GIT_COMMIT");

    // Windows gives the main thread 1 MiB of stack, Linux and macOS 8 MiB. Unoptimized
    // builds need more than 1 MiB just to build the command-line parser, so ask for the
    // same 8 MiB there (reserved address space, not memory in use).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => println!("cargo:rustc-link-arg-bins=/STACK:8388608"),
            Ok("gnu") => println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608"),
            _ => {}
        }
    }
}
