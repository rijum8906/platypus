//! Direct calls to [`auth_service::services::auth`] functions.

mod change_email;
mod change_password;
mod confirm_change_email;
mod delete_me;
mod disable_mfa;
mod enable_totp;
mod forgot_password;
mod login;
mod me;
mod recovery_codes;
mod refresh;
mod register;
mod request_email_verification;
mod reset_password;
mod setup_totp;
mod verify_email;
mod verify_mfa;
