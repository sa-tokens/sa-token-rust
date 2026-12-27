//! Prost 构建脚本 | Prost build script

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(&["proto/auth.proto"], &["proto/"])?;
    Ok(())
}
