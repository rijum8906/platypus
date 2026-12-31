// build.rs
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Point prost-build at the vendored protoc binary
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    unsafe { std::env::set_var("PROTOC", protoc); }

    
    let out_dir = std::env::var("OUT_DIR")?;

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .file_descriptor_set_path(
            std::path::PathBuf::from(&out_dir).join("proto_descriptor.bin"),
        )
        .out_dir(&out_dir)
        .compile_protos(
            &[
                // Auth Service
                "auth-service/auth/v1/auth_service.proto",
                "auth-service/auth/v1/session_service.proto",
                "auth-service/auth/v1/user_service.proto",
                "common/v1/common.proto",
            ],
            &["proto"],
        )?;

    // Re-run if any proto changes
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}