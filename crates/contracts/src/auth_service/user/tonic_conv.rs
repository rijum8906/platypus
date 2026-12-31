use crate::auth_service::user::ProfileResponse;
use crate::tonic_response_conv;
use proto::auth_service::auth::v1 as pb;
use tonic::{ Response };

tonic_response_conv!(ProfileResponse, pb::ProfileResponse);