use super::wire::*;
use crate::{tonic_request_conv, tonic_response_conv};
use proto::auth_service::auth::v1 as pb;
use tonic::{Request, Response};

tonic_request_conv!(LoginRequest, pb::LoginRequest);
tonic_request_conv!(RegisterRequest, pb::RegisterRequest);
tonic_request_conv!(VerifyMfaRequest, pb::VerifyMfaRequest);
tonic_request_conv!(RefreshRequest, pb::RefreshRequest);
tonic_request_conv!(ForgotPasswordRequest, pb::ForgotPasswordRequest);
tonic_request_conv!(PasswordChangeRequest, pb::PasswordChangeRequest);
tonic_request_conv!(PasswordResetRequest, pb::PasswordResetRequest);
tonic_request_conv!(EmailVerifyRequest, pb::EmailVerifyRequest);
tonic_request_conv!(ChangeEmailRequest, pb::ChangeEmailRequest);
tonic_request_conv!(ChangeEmailConfirmRequest, pb::ChangeEmailConfirmRequest);
tonic_request_conv!(DeleteAccountRequest, pb::DeleteAccountRequest);
tonic_request_conv!(EnableTotpRequest, pb::EnableTotpRequest);
tonic_request_conv!(RecoveryCodesRequest, pb::RecoveryCodesRequest);
tonic_request_conv!(DisableMfaRequest, pb::DisableMfaRequest);

tonic_response_conv!(AuthResponse, pb::AuthResponse);
tonic_response_conv!(LoginResponse, pb::LoginResponse);
tonic_response_conv!(RefreshResponse, pb::RefreshResponse);
tonic_response_conv!(MeResponse, pb::MeResponse);
tonic_response_conv!(SetupTotpResponse, pb::SetupTotpResponse);
tonic_response_conv!(EnableTotpResponse, pb::EnableTotpResponse);
tonic_response_conv!(RecoveryCodesResponse, pb::RecoveryCodesResponse);
