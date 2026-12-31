use super::wire::*;
use crate::symmetric_conv;
use chrono::{DateTime, Utc};
use proto::auth_service::auth::v1 as pb_auth;
use proto::auth_service::common::v1 as pb_common;
use proto::auth_service::user::v1 as pb_user;
use uuid::Uuid;

// ----- timestamp helpers -----

pub fn to_pb_timestamp(dt: DateTime<Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    }
}

pub fn from_pb_timestamp(ts: Option<prost_types::Timestamp>) -> DateTime<Utc> {
    let ts = ts.unwrap_or_default();
    let nanos = ts.nanos.max(0) as u32;
    DateTime::<Utc>::from_timestamp(ts.seconds, nanos)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap())
}

pub fn parse_timestamp(value: &str) -> prost_types::Timestamp {
    let dt = DateTime::parse_from_rfc3339(value)
        .or_else(|_| DateTime::parse_from_rfc2822(value))
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::from_timestamp(0, 0).unwrap());
    to_pb_timestamp(dt)
}

// ----- macros for simple field-for-field conversions -----

// ----- hand-written conversions (Option fields, enums, nested messages) -----

impl From<pb_auth::LoginRequest> for LoginRequest {
    fn from(v: pb_auth::LoginRequest) -> Self {
        Self {
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}
impl From<LoginRequest> for pb_auth::LoginRequest {
    fn from(v: LoginRequest) -> Self {
        Self {
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}

impl From<pb_auth::RegisterRequest> for RegisterRequest {
    fn from(v: pb_auth::RegisterRequest) -> Self {
        Self {
            name: v.name,
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}
impl From<RegisterRequest> for pb_auth::RegisterRequest {
    fn from(v: RegisterRequest) -> Self {
        Self {
            name: v.name,
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}

impl From<pb_common::UserResponse> for UserResponse {
    fn from(v: pb_common::UserResponse) -> Self {
        Self {
            display_name: v.display_name,
            username: v.username,
            email: v.email,
        }
    }
}
impl From<UserResponse> for pb_common::UserResponse {
    fn from(v: UserResponse) -> Self {
        Self {
            display_name: v.display_name,
            username: v.username,
            email: v.email,
        }
    }
}

impl From<pb_common::TokenResponse> for TokenResponse {
    fn from(v: pb_common::TokenResponse) -> Self {
        let kind = match pb_common::TokenKind::try_from(v.kind).unwrap_or_default() {
            pb_common::TokenKind::Unspecified => panic!("Unspecified token kind is not allowed"),
            pb_common::TokenKind::Bearer => TokenKind::Bearer,
            pb_common::TokenKind::Refresh => TokenKind::Refresh,
        };
        Self {
            value: v.value,
            expires_in: v.expires_in,
            kind,
        }
    }
}
impl From<TokenResponse> for pb_common::TokenResponse {
    fn from(v: TokenResponse) -> Self {
        let kind: i32 = match v.kind {
            TokenKind::Bearer => pb_common::TokenKind::Bearer.into(),
            TokenKind::Refresh => pb_common::TokenKind::Refresh.into(),
        };
        Self {
            value: v.value,
            expires_in: v.expires_in,
            kind,
        }
    }
}

impl From<pb_common::AuthResponse> for AuthResponse {
    fn from(v: pb_common::AuthResponse) -> Self {
        Self {
            user: v.user.unwrap().into(),
            access_token: v.access_token.unwrap().into(),
            refresh_token: v.refresh_token.unwrap().into(),
        }
    }
}
impl From<AuthResponse> for pb_common::AuthResponse {
    fn from(v: AuthResponse) -> Self {
        Self {
            user: Some(v.user.into()),
            access_token: Some(v.access_token.into()),
            refresh_token: Some(v.refresh_token.into()),
        }
    }
}

impl From<pb_auth::MfaChallengeResponse> for MfaChallengeResponse {
    fn from(v: pb_auth::MfaChallengeResponse) -> Self {
        Self {
            mfa_required: v.mfa_required,
            mfa_token: v.mfa_token,
        }
    }
}
impl From<MfaChallengeResponse> for pb_auth::MfaChallengeResponse {
    fn from(v: MfaChallengeResponse) -> Self {
        Self {
            mfa_required: v.mfa_required,
            mfa_token: v.mfa_token,
        }
    }
}

impl From<pb_auth::LoginResponse> for LoginResponse {
    fn from(v: pb_auth::LoginResponse) -> Self {
        match v.result.unwrap() {
            pb_auth::login_response::Result::Auth(a) => Self::Auth(a.into()),
            pb_auth::login_response::Result::MfaRequired(m) => Self::MfaRequired(m.into()),
        }
    }
}
impl From<LoginResponse> for pb_auth::LoginResponse {
    fn from(v: LoginResponse) -> Self {
        Self {
            result: Some(match v {
                LoginResponse::Auth(a) => pb_auth::login_response::Result::Auth(a.into()),
                LoginResponse::MfaRequired(m) => {
                    pb_auth::login_response::Result::MfaRequired(m.into())
                }
            }),
        }
    }
}

impl From<pb_user::MyUserResponse> for MyUserResponse {
    fn from(v: pb_user::MyUserResponse) -> Self {
        Self {
            id: Uuid::parse_str(&v.id).unwrap_or_else(|_| Uuid::nil()),
            username: v.username,
            email: v.email,
            email_verified_at: v.email_verified_at.map(|ts| from_pb_timestamp(Some(ts))),
            created_at: from_pb_timestamp(v.created_at),
            updated_at: from_pb_timestamp(v.updated_at),
        }
    }
}
impl From<MyUserResponse> for pb_user::MyUserResponse {
    fn from(v: MyUserResponse) -> Self {
        Self {
            id: v.id.to_string(),
            username: v.username,
            email: v.email,
            email_verified_at: v.email_verified_at.map(to_pb_timestamp),
            created_at: Some(to_pb_timestamp(v.created_at)),
            updated_at: Some(to_pb_timestamp(v.updated_at)),
        }
    }
}

impl From<pb_user::MyProfileResponse> for MyProfileResponse {
    fn from(v: pb_user::MyProfileResponse) -> Self {
        Self {
            id: Uuid::parse_str(&v.id).unwrap_or_else(|_| Uuid::nil()),
            name: v.name,
            display_name: v.display_name,
            avatar_url: v.avatar_url,
            about: v.about,
            updated_at: from_pb_timestamp(v.updated_at),
        }
    }
}
impl From<MyProfileResponse> for pb_user::MyProfileResponse {
    fn from(v: MyProfileResponse) -> Self {
        Self {
            id: v.id.to_string(),
            name: v.name,
            display_name: v.display_name,
            avatar_url: v.avatar_url,
            about: v.about,
            updated_at: Some(to_pb_timestamp(v.updated_at)),
        }
    }
}

impl From<pb_user::MeResponse> for MeResponse {
    fn from(v: pb_user::MeResponse) -> Self {
        Self {
            user: v.user.expect("MeResponse.user is missing").into(),
            profile: v.profile.expect("MeResponse.profile is missing").into(),
        }
    }
}
impl From<MeResponse> for pb_user::MeResponse {
    fn from(v: MeResponse) -> Self {
        Self {
            user: Some(v.user.into()),
            profile: Some(v.profile.into()),
        }
    }
}

// ----- symmetric field-for-field conversions -----

symmetric_conv!(VerifyMfaRequest, pb_auth::VerifyMfaRequest, { mfa_token, code });
symmetric_conv!(RefreshRequest, pb_auth::RefreshRequest, { refresh_token });
symmetric_conv!(RefreshResponse, pb_auth::RefreshResponse, {
    new_access_token
});
symmetric_conv!(ForgotPasswordRequest, pb_auth::ForgotPasswordRequest, { email, username });
symmetric_conv!(PasswordChangeRequest, pb_auth::PasswordChangeRequest, { old_password, new_password });
symmetric_conv!(PasswordResetRequest, pb_auth::PasswordResetRequest, { token, new_password });
symmetric_conv!(EmailVerifyRequest, pb_auth::EmailVerifyRequest, { token });
symmetric_conv!(ChangeEmailRequest, pb_auth::ChangeEmailRequest, { password, new_email });
symmetric_conv!(
    ChangeEmailConfirmRequest,
    pb_auth::ChangeEmailConfirmRequest,
    { token }
);
symmetric_conv!(DeleteAccountRequest, pb_user::DeleteAccountRequest, {
    password
});
symmetric_conv!(SetupTotpResponse, pb_auth::SetupTotpResponse, { secret, otpauth_uri });
symmetric_conv!(EnableTotpRequest, pb_auth::EnableTotpRequest, { code });
symmetric_conv!(EnableTotpResponse, pb_auth::EnableTotpResponse, {
    recovery_codes
});
symmetric_conv!(RecoveryCodesRequest, pb_auth::RecoveryCodesRequest, { password, code });
symmetric_conv!(RecoveryCodesResponse, pb_auth::RecoveryCodesResponse, {
    recovery_codes
});
symmetric_conv!(DisableMfaRequest, pb_auth::DisableMfaRequest, { password, code });
