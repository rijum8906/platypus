use crate::auth_service::session::{LogoutAllResponse, SessionResponse};
use crate::tonic_response_conv;
use proto::auth_service::session::v1 as pb_session;
use tonic::Response;

tonic_response_conv!(LogoutAllResponse, pb_session::LogoutAllResponse);
tonic_response_conv!(SessionResponse, pb_session::SessionResponse);
