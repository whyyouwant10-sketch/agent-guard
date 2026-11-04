use std::env;

fn main() {
    let build = env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=AGENT_GUARD_BUILD={}", build);
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
}
