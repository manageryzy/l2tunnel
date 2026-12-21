//! Instrumented Linux namespace lab only. Ordinary Common disconnect leaves
//! the control service running. End the training process after the lab has
//! verified delivery so LLVM's normal exit handler writes its counters.
use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(stop) = std::env::var_os("L2T_RAW_TRAINING_STOP") else {
        return ExitCode::FAILURE;
    };
    if std::env::var_os("LLVM_PROFILE_FILE").is_none() {
        return ExitCode::FAILURE;
    }
    let _watch = std::thread::spawn(move || {
        let marker = std::path::Path::new(&stop);
        while !marker.is_file() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::process::exit(0);
    });
    l2tunnel_client_core::cli::main_entry(std::env::args().skip(1))
}
