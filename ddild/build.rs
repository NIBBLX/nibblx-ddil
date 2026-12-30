use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest_dir.parent().unwrap();

    let fec_dir = root.join("core-fec/build");
    let crdt_dir = root.join("core-crdt/build");
    let wire_dir = root.join("core-wire/build");

    println!("cargo:rustc-link-search=native={}", fec_dir.display());
    println!("cargo:rustc-link-search=native={}", crdt_dir.display());
    println!("cargo:rustc-link-search=native={}", wire_dir.display());

    println!("cargo:rustc-link-lib=static=ddil_fec");
    println!("cargo:rustc-link-lib=static=ddil_crdt");
    println!("cargo:rustc-link-lib=static=ddil_wire");
    println!("cargo:rustc-link-lib=dylib=stdc++");

    println!("cargo:rerun-if-changed=../core-fec/build/libddil_fec.a");
    println!("cargo:rerun-if-changed=../core-crdt/build/libddil_crdt.a");
    println!("cargo:rerun-if-changed=../core-wire/build/libddil_wire.a");
}
