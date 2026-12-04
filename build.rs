//! Records the compiler version for the `User-Agent` header: `Capsara-SDK-rust/<version>
//! (Rust <rustc version>; <os>)`, the runtime slot the other SDKs fill with Node, the JVM or .NET.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-changed=build.rs");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8(output.stdout)
                .ok()
                .and_then(|text| text.split_whitespace().nth(1).map(str::to_owned))
        })
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=CAPSARA_RUSTC_VERSION={version}");
}
