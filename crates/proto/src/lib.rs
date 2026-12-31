// src/lib.rs

// auth_service.auth.v1 → crate::auth_service::auth::v1
pub mod auth_service {
    pub mod auth {
        pub mod v1 {
            tonic::include_proto!("auth_service.auth.v1");
        }
    }

    pub mod user {
        pub mod v1 {
            tonic::include_proto!("auth_service.user.v1");
        }
    }

    pub mod session {
        pub mod v1 {
            tonic::include_proto!("auth_service.session.v1");
        }
    }

    pub mod common {
        pub mod v1 {
            tonic::include_proto!("auth_service.common.v1");
        }
    }
}

// common.v1 → crate::common::v1
pub mod common {
    pub mod v1 {
        tonic::include_proto!("common.v1");
    }
}
