fn main() {
    // Icons are compiled in by macros that cargo doesn't track.
    println!("cargo:rerun-if-changed=icons");
    tauri_build::build()
}
