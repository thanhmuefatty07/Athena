#![forbid(unsafe_code)]
#![allow(unused_crate_dependencies)]

use std::process::ExitCode;

fn main() -> ExitCode {
    athena_gateway::daemon::run_athenad_cli()
}
