//! Shared fixtures for the gateway auth-service HTTP tests.

use std::sync::Arc;

use api_gateway::config::Config as GatewayConfig;
use api_gateway::middlewares::rate_limit::RateLimiter;
use api_gateway::routes::build_router;
use api_gateway::state::AppState;
use argon2::password_hash::phc::SaltString;
use auth_service::config::Config as AuthConfig;
use auth_service::grpc::auth::AuthServiceImpl;
use auth_service::grpc::session::SessionServiceImpl;
use auth_service::grpc::user::UserServiceImpl;
use auth_service::state::AppState as AuthState;
use axum::Router;
use proto::auth_service::auth::v1::auth_service_client::AuthServiceClient;
use proto::auth_service::auth::v1::auth_service_server::AuthServiceServer;
use proto::auth_service::session::v1::session_service_client::SessionServiceClient;
use proto::auth_service::session::v1::session_service_server::SessionServiceServer;
use proto::auth_service::user::v1::user_service_client::UserServiceClient;
use proto::auth_service::user::v1::user_service_server::UserServiceServer;
use sqlx::PgPool;
use tokio_stream::wrappers::TcpListenerStream;

pub fn test_config() -> Arc<AuthConfig> {
    Arc::new(AuthConfig {
        host: "127.0.0.1".into(),
        port: 0,
        pg_host: "localhost".into(),
        pg_port: 5435,
        pg_user: "postgres".into(),
        pg_pass: "postgres".into(),
        pg_db: "auth_service_test".into(),
        pg_sslmode: "disable".into(),
        access_jwt_secret: "test-access".into(),
        scoped_jwt_secret: "test-refresh".into(),
        totp_encryption_key: "test-totp-key".into(),
        access_token_ttl: 600,
        refresh_token_ttl: 1296000,
        scoped_token_ttl: 600,
    })
}

/// Starts the auth-service gRPC server against `pool` and builds the gateway router.
pub async fn app(pool: PgPool) -> Router {
    let auth_config = test_config();
    let auth_state = AuthState::new(pool, auth_config.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);

    let auth_service = AuthServiceImpl::new(&auth_state);
    let session_service = SessionServiceImpl::new(&auth_state);
    let user_service = UserServiceImpl::new(&auth_state);

    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(AuthServiceServer::new(auth_service))
            .add_service(SessionServiceServer::new(session_service))
            .add_service(UserServiceServer::new(user_service))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let url = format!("http://{}", addr);
    let channel = tonic::transport::Channel::from_shared(url.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();

    let state = AppState {
        auth_service: AuthServiceClient::new(channel.clone()),
        session_service: SessionServiceClient::new(channel.clone()),
        user_service: UserServiceClient::new(channel),
        config: Arc::new(GatewayConfig {
            host: "127.0.0.1".into(),
            port: 0,
            auth_service_url: url,
            access_jwt_secret: auth_config.access_jwt_secret.clone(),
        }),
        rate_limiter: RateLimiter::new(),
    };

    build_router(state)
}

pub async fn seed_user(pool: &PgPool, email: &str, password: &str) -> uuid::Uuid {
    use argon2::password_hash::PasswordHasher;

    let salt = SaltString::generate();
    let hash = argon2::Argon2::default()
        .hash_password_with_salt(password.as_bytes(), salt.as_bytes())
        .unwrap()
        .to_string();

    let username = email.split('@').next().unwrap_or(email);

    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, username, password_hash) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(email)
    .bind(username)
    .bind(hash)
    .fetch_one(pool)
    .await
    .unwrap();

    let _ = sqlx::query(
        "INSERT INTO profiles
        (user_id, name, display_name)
        VALUES ($1, $2, $3)
        RETURNING id",
    )
    .bind(id)
    .bind(username)
    .bind(username)
    .fetch_one(pool)
    .await;

    id
}
