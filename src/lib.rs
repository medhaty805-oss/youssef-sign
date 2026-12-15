include!("main.rs");

use std::sync::Once;

static START: Once = Once::new();

#[no_mangle]
pub extern "C" fn start_youssefsign() {
    START.call_once(|| {
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Runtime::new()
                .expect("Failed to create YoussefSign runtime");
            if let Err(err) = runtime.block_on(run_server()) {
                eprintln!("YoussefSign server stopped: {err:#}");
            }
        });
    });
}
