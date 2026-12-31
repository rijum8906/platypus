#[macro_export]
macro_rules! symmetric_conv {
    ($local:ty, $pb:ty, { $($field:ident),* $(,)? }) => {
        impl From<$pb> for $local {
            fn from(value: $pb) -> Self { Self { $($field: value.$field),* } }
        }
        impl From<$local> for $pb {
            fn from(value: $local) -> Self { Self { $($field: value.$field),* } }
        }
    };
}

#[macro_export]
macro_rules! tonic_request_conv {
    ($local:ty, $pb:ty) => {
        impl From<Request<$pb>> for $local {
            fn from(v: Request<$pb>) -> Self {
                v.into_inner().into()
            }
        }
        impl From<$local> for Request<$pb> {
            fn from(v: $local) -> Self {
                Request::new(v.into())
            }
        }
    };
}

#[macro_export]
macro_rules! tonic_response_conv {
    ($local:ty, $pb:ty) => {
        impl From<Response<$pb>> for $local {
            fn from(v: Response<$pb>) -> Self {
                v.into_inner().into()
            }
        }
        impl From<$local> for Response<$pb> {
            fn from(v: $local) -> Self {
                Response::new(v.into())
            }
        }
    };
}
