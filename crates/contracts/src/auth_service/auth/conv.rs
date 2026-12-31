use super::wire::*;
use crate::symmetric_conv;
use chrono::{DateTime, Utc};
use proto::auth_service::auth::v1 as pb;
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

impl From<pb::LoginRequest> for LoginRequest {
    fn from(v: pb::LoginRequest) -> Self {
        Self {
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}
impl From<LoginRequest> for pb::LoginRequest {
    fn from(v: LoginRequest) -> Self {
        Self {
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}

impl From<pb::RegisterRequest> for RegisterRequest {
    fn from(v: pb::RegisterRequest) -> Self {
        Self {
            name: v.name,
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}
impl From<RegisterRequest> for pb::RegisterRequest {
    fn from(v: RegisterRequest) -> Self {
        Self {
            name: v.name,
            email: v.email,
            username: v.username,
            password: v.password,
        }
    }
}

impl From<pb::UserResponse> for UserResponse {
    fn from(v: pb::UserResponse) -> Self {
        Self {
            display_name: v.display_name,
            username: v.username,
            email: v.email,
        }
    }
}
impl From<UserResponse> for pb::UserResponse {
    fn from(v: UserResponse) -> Self {
        Self {
            display_name: v.display_name,
            username: v.username,
            email: v.email,
        }
    }
}

impl From<pb::TokenResponse> for TokenResponse {
    fn from(v: pb::TokenResponse) -> Self {
        let kind = match pb::TokenKind::try_from(v.kind).unwrap_or_default() {
            pb::TokenKind::Unspecified => panic!("Unspecified token kind is not allowed"),
            pb::TokenKind::Bearer => TokenKind::Bearer,
            pb::TokenKind::Refresh => TokenKind::Refresh,
        };
        Self {
            value: v.value,
            expires_in: v.expires_in,
            kind,
        }
    }
}
impl From<TokenResponse> for pb::TokenResponse {
    fn from(v: TokenResponse) -> Self {
        let kind: i32 = match v.kind {
            TokenKind::Bearer => pb::TokenKind::Bearer.into(),
            TokenKind::Refresh => pb::TokenKind::Refresh.into(),
        };
        Self {
            value: v.value,
            expires_in: v.expires_in,
            kind,
        }
    }
}

impl From<pb::AuthResponse> for AuthResponse {
    fn from(v: pb::AuthResponse) -> Self {
        Self {
            user: v.user.unwrap().into(),
            access_token: v.access_token.unwrap().into(),
            refresh_token: v.refresh_token.unwrap().into(),
        }
    }
}
impl From<AuthResponse> for pb::AuthResponse {
    fn from(v: AuthResponse) -> Self {
        Self {
            user: Some(v.user.into()),
            access_token: Some(v.access_token.into()),
            refresh_token: Some(v.refresh_token.into()),
        }
    }
}

impl From<pb::MfaChallengeResponse> for MfaChallengeResponse {
    fn from(v: pb::MfaChallengeResponse) -> Self {
        Self {
            mfa_required: v.mfa_required,
            mfa_token: v.mfa_token,
        }
    }
}
impl From<MfaChallengeResponse> for pb::MfaChallengeResponse {
    fn from(v: MfaChallengeResponse) -> Self {
        Self {
            mfa_required: v.mfa_required,
            mfa_token: v.mfa_token,
        }
    }
}

impl From<pb::LoginResponse> for LoginResponse {
    fn from(v: pb::LoginResponse) -> Self {
        match v.result.unwrap() {
            pb::login_response::Result::Auth(a) => Self::Auth(a.into()),
            pb::login_response::Result::MfaRequired(m) => Self::MfaRequired(m.into()),
        }
    }
}
impl From<LoginResponse> for pb::LoginResponse {
    fn from(v: LoginResponse) -> Self {
        Self {
            result: Some(match v {
                LoginResponse::Auth(a) => pb::login_response::Result::Auth(a.into()),
                LoginResponse::MfaRequired(m) => pb::login_response::Result::MfaRequired(m.into()),
            }),
        }
    }
}

impl From<pb::MyUserResponse> for MyUserResponse {
    fn from(v: pb::MyUserResponse) -> Self {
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
impl From<MyUserResponse> for pb::MyUserResponse {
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

impl From<pb::MyProfileResponse> for MyProfileResponse {
    fn from(v: pb::MyProfileResponse) -> Self {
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
impl From<MyProfileResponse> for pb::MyProfileResponse {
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

impl From<pb::MeResponse> for MeResponse {
    fn from(v: pb::MeResponse) -> Self {
        Self {
            user: v.user.expect("MeResponse.user is missing").into(),
            profile: v.profile.expect("MeResponse.profile is missing").into(),
        }
    }
}
impl From<MeResponse> for pb::MeResponse {
    fn from(v: MeResponse) -> Self {
        Self {
            user: Some(v.user.into()),
            profile: Some(v.profile.into()),
        }
    }
}

// ----- symmetric field-for-field conversions -----

symmetric_conv!(VerifyMfaRequest, pb::VerifyMfaRequest, { mfa_token, code });
symmetric_conv!(RefreshRequest, pb::RefreshRequest, { refresh_token });
symmetric_conv!(RefreshResponse, pb::RefreshResponse, { new_access_token });
symmetric_conv!(ForgotPasswordRequest, pb::ForgotPasswordRequest, { email, username });
symmetric_conv!(PasswordChangeRequest, pb::PasswordChangeRequest, { old_password, new_password });
symmetric_conv!(PasswordResetRequest, pb::PasswordResetRequest, { token, new_password });
symmetric_conv!(EmailVerifyRequest, pb::EmailVerifyRequest, { token });
symmetric_conv!(ChangeEmailRequest, pb::ChangeEmailRequest, { password, new_email });
symmetric_conv!(ChangeEmailConfirmRequest, pb::ChangeEmailConfirmRequest, {
    token
});
symmetric_conv!(DeleteAccountRequest, pb::DeleteAccountRequest, { password });
symmetric_conv!(SetupTotpResponse, pb::SetupTotpResponse, { secret, otpauth_uri });
symmetric_conv!(EnableTotpRequest, pb::EnableTotpRequest, { code });
symmetric_conv!(EnableTotpResponse, pb::EnableTotpResponse, {
    recovery_codes
});
symmetric_conv!(RecoveryCodesRequest, pb::RecoveryCodesRequest, { password, code });
symmetric_conv!(RecoveryCodesResponse, pb::RecoveryCodesResponse, {
    recovery_codes
});
symmetric_conv!(DisableMfaRequest, pb::DisableMfaRequest, { password, code });
