use std::process::Command;

#[test]
fn cli_without_command_shows_usage_and_fails() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_kablo")).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("usage: kablo"));
    Ok(())
}
