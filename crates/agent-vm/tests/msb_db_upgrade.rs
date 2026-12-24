//! Compatibility checks for an existing `MSB_HOME` database.
//!
//! The fixture applies only an early migration prefix, then opens the catalog
//! through the bundled SDK, exercising the real migration and saved-config
//! paths. It is not the previous pin's schema: that pin (v0.7.13) already
//! registered the same migrations as this one, so upgrading from it migrates
//! nothing.

use std::path::Path;

use microsandbox_db::compat;
use microsandbox_migration::{Migrator, MigratorTrait};
use sea_orm_v2::{ConnectionTrait, Database, DatabaseBackend, Statement};
use semver::Version;

const EARLY_MIGRATION_COUNT: u32 = 9;
const LEGACY_CONFIG: &str = r#"{"name":"legacy","image":{"Oci":{"reference":"alpine"}},"network":{"secrets":{"secrets":{"token":{"kind":"file","path":"/var/lib/legacy/token"}}}}}"#;
const PLAIN_LEGACY_CONFIG: &str = r#"{"name":"legacy","image":{"Oci":{"reference":"alpine"}}}"#;

async fn seed_early_db(db_path: &Path, config: &str) -> Result<(), sea_orm_v2::DbErr> {
    std::fs::create_dir_all(db_path.parent().expect("db parent")).expect("create db dir");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let db = Database::connect(&url).await?;
    Migrator::up(&db, Some(EARLY_MIGRATION_COUNT)).await?;
    db.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO sandbox (name, config, status, created_at, updated_at) \
         VALUES ('legacy', ?, 'Stopped', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
        vec![config.to_owned().into()],
    ))
    .await?;
    db.close().await?;
    Ok(())
}

fn db_path(home: &Path) -> std::path::PathBuf {
    home.join("db").join("msb.db")
}

fn sqlite_url(home: &Path) -> String {
    format!("sqlite://{}", db_path(home).display())
}

#[tokio::test]
async fn early_schema_database_opens_and_preserves_saved_configs() {
    let home = tempfile::tempdir().unwrap();
    seed_early_db(&db_path(home.path()), PLAIN_LEGACY_CONFIG)
        .await
        .expect("seed early database");

    let legacy_version = Version::new(0, 7, 13);
    let pre_downgrade = Database::connect(&sqlite_url(home.path()))
        .await
        .expect("open seeded database");
    compat::config::prepare(&pre_downgrade, &legacy_version)
        .await
        .expect("legacy saved config remains representable for v0.7.13");
    pre_downgrade.close().await.unwrap();

    let context = microsandbox::LocalContext::builder()
        .config_path(home.path().join("missing-config.json"))
        .home(home.path())
        .build()
        .expect("build local context over the early database");
    let page = microsandbox::Context::sandboxes(&context)
        .list()
        .await
        .expect("open and migrate the early database");
    assert_eq!(page.sandboxes.len(), 1);
    assert_eq!(page.sandboxes[0].name(), "legacy");

    let db = Database::connect(&sqlite_url(home.path()))
        .await
        .expect("reopen migrated database");
    let versions = db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT version FROM seaql_migrations",
        ))
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.try_get::<String>("", "version").unwrap())
        .collect::<std::collections::HashSet<_>>();
    let bundled = Migrator::get_migration_files()
        .iter()
        .map(|migration| migration.name().to_string())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(versions, bundled);

    let row = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT config FROM sandbox WHERE name = 'legacy'",
        ))
        .await
        .unwrap()
        .expect("legacy row remains");
    let saved: String = row.try_get("", "config").unwrap();
    assert_eq!(saved, PLAIN_LEGACY_CONFIG);
    db.close().await.unwrap();
}

#[tokio::test]
async fn downgrade_to_v0_7_13_refuses_fork_only_secret_fields() {
    let home = tempfile::tempdir().unwrap();
    seed_early_db(&db_path(home.path()), LEGACY_CONFIG)
        .await
        .expect("seed early database");

    let db = Database::connect(&sqlite_url(home.path()))
        .await
        .expect("open seeded database");
    let err = compat::config::prepare(&db, &Version::new(0, 7, 13))
        .await
        .expect_err("fork-only secret fields must not downgrade silently");
    let message = err.to_string();
    assert!(
        message.contains("secret_config_downgrade_unrepresentable"),
        "unexpected downgrade error: {message}"
    );
    assert!(
        message.contains("file-backed secret sources require v0.8.7 or later"),
        "unexpected downgrade reason: {message}"
    );
    db.close().await.unwrap();
}
