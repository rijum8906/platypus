use crate::models::{Token, TokenScope};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub async fn insert(
    pg_pool: &PgPool,
    user_id: Uuid,
    token_scope: TokenScope,
    token_hash: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Token> {
    sqlx::query_as::<_, Token>(
        "INSERT INTO tokens (user_id, scope, token_hash, expires_at) VALUES  ($1, $2, $3, $4) RETURNING *)"
    )
    .bind(user_id)
    .bind(token_scope)
    .bind(token_hash)
    .bind(expires_at)
    .fetch_one(pg_pool)
    .await
}

pub async fn find_by_token_hash(pg_pool: &PgPool, token_hash: &str) -> sqlx::Result<Option<Token>> {
    sqlx::query_as::<_, Token>("SELECT * FROM tokens WHERE token_hash = $1")
        .bind(token_hash)
        .fetch_optional(pg_pool)
        .await
}

pub async fn verify_token(pg_pool: &PgPool, token_hash: &str) -> sqlx::Result<u64> {
    let res = sqlx::query("UPDATE tokens SET used_at = now() WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pg_pool)
        .await?;

    Ok(res.rows_affected())
}

pub async fn delete_by_id(pg_pool: &PgPool, id: Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM tokens WHERE id = $1")
        .bind(id)
        .execute(pg_pool)
        .await?;

    Ok(res.rows_affected())
}

pub async fn delete_all_by_user_id(pg_pool: &PgPool, user_id: &Uuid) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(pg_pool)
        .await?;

    Ok(res.rows_affected())
}
