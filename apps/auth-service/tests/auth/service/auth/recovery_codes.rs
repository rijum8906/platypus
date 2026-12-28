//! Direct calls to [`auth_service::services::auth::recovery_codes`].

use auth_service::middlewares::auth::AccessClaims;
use auth_service::services::auth;
use auth_service::utils::token::hash_token;
use auth_service::utils::totp;
use common::error::api::ApiError;
use contracts::auth_service::auth::RecoveryCodesRequest;
use uuid::Uuid;

use sqlx::PgPool;

use crate::common::seed_user;

/// Builds access claims for `user_id` with an arbitrary session id.
fn claims(user_id: Uuid) -> AccessClaims {
    AccessClaims {
        sub: user_id.to_string(),
        sid: Uuid::new_v4().to_string(),
        exp: 0,
        iat: 0,
        kind: "access".into(),
    }
}

/// Stores an MFA settings row and returns its secret.
async fn seed_mfa(pool: &PgPool, user_id: Uuid, enabled: bool) -> String {
    let secret = totp::generate_secret();
    sqlx::query("INSERT INTO mfa_settings (user_id, totp_secret, enabled) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(&secret)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    secret
}

/// A code that is not valid at the current time.
fn wrong_code(secret: &str) -> String {
    let current = totp::code_at(secret, totp::now_secs()).unwrap();
    if current == "000000" {
        "000001".into()
    } else {
        "000000".into()
    }
}

/// Calls `recovery_codes` with exactly one credential.
async fn regenerate(
    pool: &PgPool,
    claims: AccessClaims,
    password: Option<&str>,
    code: Option<&str>,
) -> Result<contracts::auth_service::auth::RecoveryCodesResponse, ApiError> {
    auth::recovery_codes(
        pool,
        claims,
        RecoveryCodesRequest {
            password: password.map(Into::into),
            code: code.map(Into::into),
        },
    )
    .await
}

/// Reads the stored recovery code hashes for `user_id`.
async fn stored_hashes(pool: &PgPool, user_id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT recovery_code_hashes FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// ============================================================
// services::auth::recovery_codes — POST /api/v1/auth/mfa/recovery-codes
// ============================================================

#[sqlx::test]
async fn recovery_codes_with_password_returns_new_codes_and_replaces_old_hashes(pool: PgPool) {
    let user_id = seed_user(&pool, "alice@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;
    sqlx::query("UPDATE mfa_settings SET recovery_code_hashes = $2 WHERE user_id = $1")
        .bind(user_id)
        .bind(vec!["old-hash".to_string()])
        .execute(&pool)
        .await
        .unwrap();

    let resp = regenerate(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap();

    assert_eq!(resp.recovery_codes.len(), 8);
    let mut unique = resp.recovery_codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 8);

    let hashes = stored_hashes(&pool, user_id).await;
    assert_eq!(hashes.len(), 8);
    assert!(!hashes.iter().any(|h| h == "old-hash"));
    for code in &resp.recovery_codes {
        assert!(hashes.contains(&hash_token(code)));
        assert!(!hashes.contains(code), "raw recovery code was stored");
    }

    let enabled: bool = sqlx::query_scalar("SELECT enabled FROM mfa_settings WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(enabled);
}

#[sqlx::test]
async fn recovery_codes_with_totp_code_replaces_hashes(pool: PgPool) {
    let user_id = seed_user(&pool, "bob@example.com", "Hunter2!").await;
    let secret = seed_mfa(&pool, user_id, true).await;
    let before = stored_hashes(&pool, user_id).await;
    let code = totp::code_at(&secret, totp::now_secs()).unwrap();

    let resp = regenerate(&pool, claims(user_id), None, Some(&code))
        .await
        .unwrap();
    assert_eq!(resp.recovery_codes.len(), 8);

    let after = stored_hashes(&pool, user_id).await;
    assert_eq!(after.len(), 8);
    for hash in &resp.recovery_codes {
        assert!(after.contains(&hash_token(hash)));
    }
    assert_ne!(before, after);
}

#[sqlx::test]
async fn recovery_codes_rejects_a_wrong_password(pool: PgPool) {
    let user_id = seed_user(&pool, "carol@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;
    let before = stored_hashes(&pool, user_id).await;

    let err = regenerate(&pool, claims(user_id), Some("WrongPass1!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
    assert_eq!(stored_hashes(&pool, user_id).await, before);
}

#[sqlx::test]
async fn recovery_codes_rejects_a_wrong_code(pool: PgPool) {
    let user_id = seed_user(&pool, "dave@example.com", "Hunter2!").await;
    let secret = seed_mfa(&pool, user_id, true).await;
    let before = stored_hashes(&pool, user_id).await;

    let err = regenerate(&pool, claims(user_id), None, Some(&wrong_code(&secret)))
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
    assert_eq!(stored_hashes(&pool, user_id).await, before);
}

#[sqlx::test]
async fn recovery_codes_rejects_missing_or_ambiguous_credentials(pool: PgPool) {
    let user_id = seed_user(&pool, "erin@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;

    for (password, code) in [
        (None, None),
        (Some("Hunter2!"), Some("123456")),
    ] {
        let err = regenerate(&pool, claims(user_id), password, code)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)), "got {err:?}");
    }
}

#[sqlx::test]
async fn recovery_codes_rejects_invalid_field_shapes(pool: PgPool) {
    let user_id = seed_user(&pool, "frank@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;

    let err = regenerate(&pool, claims(user_id), Some(""), None)
        .await
        .unwrap_err();
    match err {
        ApiError::Validation(fields) => {
            assert!(fields.iter().any(|f| f.field == "password"))
        }
        other => panic!("expected validation error, got {other:?}"),
    }

    let err = regenerate(&pool, claims(user_id), None, Some("123"))
        .await
        .unwrap_err();
    match err {
        ApiError::Validation(fields) => assert!(fields.iter().any(|f| f.field == "code")),
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[sqlx::test]
async fn recovery_codes_rejects_when_mfa_is_not_setup(pool: PgPool) {
    let user_id = seed_user(&pool, "grace@example.com", "Hunter2!").await;

    let err = regenerate(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)), "got {err:?}");
}

#[sqlx::test]
async fn recovery_codes_rejects_when_mfa_setup_is_not_enabled(pool: PgPool) {
    let user_id = seed_user(&pool, "heidi@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, false).await;
    let before = stored_hashes(&pool, user_id).await;

    let err = regenerate(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::BadRequest(_)), "got {err:?}");
    assert_eq!(stored_hashes(&pool, user_id).await, before);
}

#[sqlx::test]
async fn recovery_codes_rejects_a_malformed_subject(pool: PgPool) {
    let claims = AccessClaims {
        sub: "not-a-uuid".into(),
        sid: Uuid::new_v4().to_string(),
        exp: 0,
        iat: 0,
        kind: "access".into(),
    };
    let err = regenerate(&pool, claims, Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}

#[sqlx::test]
async fn recovery_codes_rejects_an_unknown_user(pool: PgPool) {
    let err = regenerate(&pool, claims(Uuid::new_v4()), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::TokenInvalid), "got {err:?}");
}

#[sqlx::test]
async fn recovery_codes_rejects_a_deleted_user(pool: PgPool) {
    let user_id = seed_user(&pool, "ivan@example.com", "Hunter2!").await;
    seed_mfa(&pool, user_id, true).await;
    sqlx::query("UPDATE users SET deleted_at = now(), status = 'deleted' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let err = regenerate(&pool, claims(user_id), Some("Hunter2!"), None)
        .await
        .unwrap_err();
    assert!(matches!(err, ApiError::InvalidAuth), "got {err:?}");
}
