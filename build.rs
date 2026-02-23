fn main() {
    // Whitebox: auth key pair derived from keyin at compile time.
    // Keyin source (in order): 1) keyin.txt in project root, 2) WHITEBOX_KEYIN env, 3) default.
    // To use file: echo 123123 > keyin.txt then cargo build
    let keyin = if let Ok(content) = std::fs::read_to_string("keyin.txt") {
        content.trim().to_string()
    } else if let Ok(env_val) = std::env::var("WHITEBOX_KEYIN") {
        env_val
    } else {
        "whitebox-default-keyin".into()
    };
    let keyin = if keyin.is_empty() {
        "whitebox-default-keyin".into()
    } else {
        keyin
    };
    println!("cargo:rustc-env=WHITEBOX_KEYIN={}", keyin);
    println!("cargo:rerun-if-env-changed=WHITEBOX_KEYIN");
    println!("cargo:rerun-if-changed=keyin.txt");
}