use rand::random;

pub fn generate_random_secret() -> String {
    let bytes: [u8; 32] = random();

    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
