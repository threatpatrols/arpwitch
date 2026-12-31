use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(arpwitch::app::run_cli(std::env::args_os().collect()))
}
