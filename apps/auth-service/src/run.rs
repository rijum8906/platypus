//! Service startup: configuration, database connection, migrations, and the
//! gRPC server.

use std::sync::Arc;

use crate::grpc::auth::AuthServiceImpl;
use crate::grpc::session::SessionServiceImpl;
use crate::grpc::user::UserServiceImpl;
use crate::{config, state::AppState};
use common::{
    config::env,
    error::app::{AppError, AppResult},
    logging,
};
use proto::auth_service::auth::v1::auth_service_server::AuthServiceServer;
use proto::auth_service::session::v1::session_service_server::SessionServiceServer;
use proto::auth_service::user::v1::user_service_server::UserServiceServer;
use sqlx::postgres::PgPoolOptions;

/// Service name reported on every log line emitted by this process.
pub static APP_NAME: &str = "auth-service";

/// Boots the service and serves gRPC until the process is stopped.
///
/// # Errors
///
/// Returns [`AppError`] when the configuration is missing or malformed, the
/// database is unreachable, a migration fails, the listen address cannot be
/// bound, or the server exits with a transport error.
pub async fn run() -> AppResult {
    logging::init(APP_NAME);

    let config = Arc::new(env::load::<config::Config>()?);
    tracing::info!(host = %config.host, port = config.port, "auth-service starting");

    let pg_conn_url = config.pg_conn_url();

    tracing::info!(
        host = %config.pg_host,
        port = config.pg_port,
        database = %config.pg_db,
        "connecting to database"
    );
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&pg_conn_url)
        .await?;
    tracing::info!("database connected");

    tracing::info!("running migrations");
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    let app_state = AppState::new(pool, config.clone());
    let auth_service = AuthServiceImpl::new(&app_state);
    let session_service = SessionServiceImpl::new(&app_state);
    let user_service = UserServiceImpl::new(&app_state);

    let addr = format!("{}:{}", config.host, config.port)
        .parse::<std::net::SocketAddr>()
        .map_err(|e| AppError::NotInitialized(format!("invalid listen address: {e}")))?;

    tracing::info!(%addr, "auth-service listening");
    tonic::transport::Server::builder()
        .add_service(AuthServiceServer::new(auth_service))
        .add_service(SessionServiceServer::new(session_service))
        .add_service(UserServiceServer::new(user_service))
        .serve(addr)
        .await?;

    Ok(())
}
