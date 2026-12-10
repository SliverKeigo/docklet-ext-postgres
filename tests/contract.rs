use docklet_driver_api::{
    ConnectionConfig, ConnectionId, DatabaseDriver, DatabaseError, DatabaseKind,
};
use docklet_ext_postgres::PostgresDriver;
use futures_executor::block_on;

#[test]
fn kind_and_config_validation() {
    let driver = PostgresDriver::new();
    assert_eq!(driver.kind(), DatabaseKind::Postgres);
    assert!(block_on(driver.check()).is_ok());

    let wrong = ConnectionConfig::Mysql {
        host: "localhost".into(),
        port: 3306,
        database: None,
        user: "root".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(wrong, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    let empty_host = ConnectionConfig::Postgres {
        host: " ".into(),
        port: 5432,
        database: "postgres".into(),
        user: "postgres".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(empty_host, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    assert!(matches!(
        block_on(driver.disconnect(&ConnectionId("nope".into()))),
        Err(DatabaseError::UnknownConnection { .. })
    ));
}
