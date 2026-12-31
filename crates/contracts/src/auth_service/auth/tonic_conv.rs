use super::wire::*;
use crate::{tonic_request_conv, tonic_response_conv};
use proto::auth_service::auth::v1 as pb_auth;
use proto::auth_service::common::v1 as pb_common;
use proto::auth_service::user::v1 as pb_user;
use tonic::{Request, Response};

tonic_request_conv!(LoginRequest, pb_auth::LoginRequest);
tonic_request_conv!(RegisterRequest, pb_auth::RegisterRequest);
tonic_request_conv!(VerifyMfaRequest, pb_auth::VerifyMfaRequest);
tonic_request_conv!(RefreshRequest, pb_auth::RefreshRequest);
tonic_request_conv!(ForgotPasswordRequest, pb_auth::ForgotPasswordRequest);
tonic_request_conv!(PasswordChangeRequest, pb_auth::PasswordChangeRequest);
tonic_request_conv!(PasswordResetRequest, pb_auth::PasswordResetRequest);
tonic_request_conv!(EmailVerifyRequest, pb_auth::EmailVerifyRequest);
tonic_request_conv!(ChangeEmailRequest, pb_auth::ChangeEmailRequest);
tonic_request_conv!(
    ChangeEmailConfirmRequest,
    pb_auth::ChangeEmailConfirmRequest
);
tonic_request_conv!(DeleteAccountRequest, pb_user::DeleteAccountRequest);
tonic_request_conv!(EnableTotpRequest, pb_auth::EnableTotpRequest);
tonic_request_conv!(RecoveryCodesRequest, pb_auth::RecoveryCodesRequest);
tonic_request_conv!(DisableMfaRequest, pb_auth::DisableMfaRequest);

tonic_response_conv!(AuthResponse, pb_common::AuthResponse);
tonic_response_conv!(LoginResponse, pb_auth::LoginResponse);
tonic_response_conv!(RefreshResponse, pb_auth::RefreshResponse);
tonic_response_conv!(MeResponse, pb_user::MeResponse);
tonic_response_conv!(SetupTotpResponse, pb_auth::SetupTotpResponse);
tonic_response_conv!(EnableTotpResponse, pb_auth::EnableTotpResponse);
tonic_response_conv!(RecoveryCodesResponse, pb_auth::RecoveryCodesResponse);
