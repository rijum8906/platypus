use crate::auth_service::user::ProfileResponse;
use crate::tonic_response_conv;
use proto::auth_service::user::v1 as pb_user;
use tonic::Response;

tonic_response_conv!(ProfileResponse, pb_user::ProfileResponse);
