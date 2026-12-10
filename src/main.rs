use std::sync::Arc;

use docklet_driver_api::protocol;
use docklet_ext_postgres::PostgresDriver;

fn main() {
    let driver = Arc::new(PostgresDriver::new());
    if let Err(err) = protocol::serve(driver, env!("CARGO_PKG_VERSION")) {
        eprintln!("docklet-driver-postgres: {err}");
        std::process::exit(1);
    }
}
