fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(feature = "grpc-lab")]
    {
        use tonic_build::manual::{Builder, Method, Service};

        let exchange = Method::builder()
            .name("exchange")
            .route_name("Exchange")
            .input_type("crate::Packet")
            .output_type("crate::Packet")
            .codec_path("tonic_prost::ProstCodec")
            .client_streaming()
            .server_streaming()
            .build();
        let service = Service::builder()
            .name("PacketLab")
            .package("axp.lab.v1")
            .method(exchange)
            .build();
        Builder::new().compile(&[service]);
    }
}
