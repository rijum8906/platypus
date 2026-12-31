use crate::auth_service::session::{LogoutAllResponse, SessionResponse};
use crate::{tonic_request_conv, tonic_response_conv};
use proto::auth_service::auth::v1 as pb;
use tonic::{Request, Response};

tonic_response_conv!(LogoutAllResponse, pb::LogoutAllResponse);
tonic_response_conv!(SessionResponse, pb::SessionResponse);
