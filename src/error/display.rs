use std::{
    error::Error as StdError,
    fmt::{self, Display},
};

#[cfg(feature = "put")]
use super::repr::{IoError, StageOperation};
use super::{
    Error,
    repr::{
        AuthError, CancelledError, ConfigError, InternalError, NetworkError, ProtocolError, Repr,
        ServerError, TimeoutError,
    },
};

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.repr {
            Repr::Config(ConfigError::InvalidUrl(message)) => write!(f, "invalid URL: {message}"),
            Repr::Config(ConfigError::HttpClientBuild(_source)) => {
                f.write_str("HTTP client build error")
            }
            Repr::Auth(AuthError::LoginRejected {
                message: Some(message),
            }) => write!(f, "authentication rejected: {message}"),
            Repr::Auth(AuthError::LoginRejected { message: None }) => {
                f.write_str("authentication rejected")
            }
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::KeyParse(_source)) => f.write_str("private key error"),
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::DerParse(_source)) => f.write_str("DER error"),
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::JwtSign(_source)) => f.write_str("JWT error"),
            #[cfg(feature = "external-browser-sso")]
            Repr::Auth(AuthError::ExternalBrowser { message, .. }) => {
                write!(f, "external browser authentication error: {message}")
            }
            Repr::Network {
                error: NetworkError::Http(_source),
                ..
            } => f.write_str("network error"),
            Repr::Network {
                error:
                    NetworkError::HttpStatus {
                        status,
                        body_preview,
                    },
                ..
            } => {
                write!(f, "HTTP {status}: {body_preview}")
            }
            Repr::Network {
                error:
                    NetworkError::ChunkDownload {
                        status,
                        body_preview,
                    },
                ..
            } => {
                write!(
                    f,
                    "chunk download failed with HTTP {status}: {body_preview}"
                )
            }
            #[cfg(feature = "put")]
            Repr::Network {
                error:
                    NetworkError::StageRequest {
                        operation,
                        object,
                        status,
                        body_preview,
                    },
                ..
            } => {
                let operation = match operation {
                    StageOperation::Upload => "upload of",
                    StageOperation::ExistenceCheck => "existence check for",
                };
                write!(
                    f,
                    "stage {operation} {object} failed with HTTP {status}: {body_preview}"
                )
            }
            Repr::Server(ServerError {
                code,
                message,
                query_id,
            }) => {
                match (code.as_deref(), message.as_deref()) {
                    (Some(code), Some(message)) => {
                        write!(f, "Snowflake server error {code}: {message}")?
                    }
                    (Some(code), None) => write!(f, "Snowflake server error {code}")?,
                    (None, Some(message)) => write!(f, "Snowflake server error: {message}")?,
                    (None, None) => f.write_str("Snowflake server error")?,
                }
                if let Some(query_id) = query_id {
                    write!(f, " (query id: {query_id})")?;
                }
                Ok(())
            }
            Repr::Cancelled(CancelledError {
                message, query_id, ..
            }) => {
                f.write_str("query cancelled")?;
                if let Some(message) = message {
                    write!(f, ": {message}")?;
                }
                if let Some(query_id) = query_id {
                    write!(f, " (query id: {query_id})")?;
                }
                Ok(())
            }
            Repr::SessionExpired(_) => f.write_str("session expired"),
            Repr::Timeout {
                error: TimeoutError::Request(_),
                ..
            } => f.write_str("network request timed out"),
            Repr::Timeout {
                error: TimeoutError::Query,
                ..
            } => f.write_str("timed out waiting for query response"),
            Repr::Timeout {
                error: TimeoutError::QueryCancel,
                ..
            } => f.write_str("timed out waiting for query cancellation response"),
            #[cfg(feature = "external-browser-sso")]
            Repr::Timeout {
                error: TimeoutError::BrowserCallback,
                ..
            } => f.write_str("timed out waiting for external browser callback"),
            Repr::Protocol {
                error:
                    ProtocolError::JsonParse {
                        source: _source,
                        body_preview,
                    },
                ..
            } => write!(f, "JSON parse error; body preview: {body_preview:?}"),
            Repr::Protocol {
                error:
                    ProtocolError::InvalidResponseUrl {
                        path,
                        value_preview,
                        source: _source,
                    },
                ..
            } => write!(
                f,
                "invalid URL in Snowflake response field {path}; value: {value_preview}"
            ),
            Repr::Protocol {
                error: ProtocolError::InvalidField { path, reason },
                ..
            } => {
                write!(f, "invalid Snowflake response field {path}: {reason}")
            }
            Repr::Protocol {
                error: ProtocolError::MissingField { field },
                ..
            } => {
                write!(f, "missing required field in Snowflake response: {field}")
            }
            Repr::Protocol {
                error: ProtocolError::HeaderConversion(_source),
                ..
            } => f.write_str("header conversion error"),
            Repr::Protocol {
                error: ProtocolError::InvalidResponseHeaderValue(_source),
                ..
            } => f.write_str("invalid header value in Snowflake response"),
            Repr::Protocol {
                error: ProtocolError::NoPollingUrlAsyncQuery,
                ..
            } => f.write_str("async response doesn't contain a URL to poll for results"),
            Repr::Protocol {
                error: ProtocolError::UnsupportedResultFormat(message),
                ..
            } => {
                write!(f, "unsupported result format: {message}")
            }
            Repr::Protocol {
                error: ProtocolError::UnsupportedCommand(command),
                ..
            } => {
                write!(f, "unsupported Snowflake command in response: {command}")
            }
            Repr::Protocol {
                error:
                    ProtocolError::InvalidChunkFormat {
                        message,
                        source: Some(_source),
                    },
                ..
            } => {
                write!(f, "chunk download error: {message}")
            }
            Repr::Protocol {
                error:
                    ProtocolError::InvalidChunkFormat {
                        message,
                        source: None,
                    },
                ..
            } => {
                write!(f, "chunk download error: {message}")
            }
            Repr::Protocol {
                error: ProtocolError::RowsetParse(error),
                ..
            } => Display::fmt(error, f),
            Repr::Internal {
                error: InternalError::FutureJoin(_source),
                ..
            } => f.write_str("future join error"),
            #[cfg(feature = "put")]
            Repr::Internal {
                error: InternalError::RandomUnavailable(_source),
                ..
            } => f.write_str("the system random number generator is unavailable"),
            Repr::BindEncode { message, .. } => write!(f, "bind encode error: {message}"),
            #[cfg(feature = "put")]
            Repr::Io { error, .. } => Display::fmt(error, f),
            Repr::Other(message) => write!(f, "snowflake connector error: {message}"),
            Repr::Schema(error) => Display::fmt(error, f),
            Repr::CellDecode(error) => Display::fmt(error, f),
            Repr::CustomPlan(error) => Display::fmt(error, f),
            Repr::RowConversion(error) => Display::fmt(error, f),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &*self.repr {
            Repr::Config(ConfigError::HttpClientBuild(source)) => Some(source),
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::KeyParse(source)) => Some(source.as_ref()),
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::DerParse(source)) => Some(source.as_ref()),
            #[cfg(feature = "key-pair-auth")]
            Repr::Auth(AuthError::JwtSign(source)) => Some(source.as_ref()),
            #[cfg(feature = "external-browser-sso")]
            Repr::Auth(AuthError::ExternalBrowser {
                source: Some(source),
                ..
            }) => Some(source.as_ref()),
            Repr::Timeout {
                error: TimeoutError::Request(source),
                ..
            } => Some(source),
            Repr::Network {
                error: NetworkError::Http(source),
                ..
            } => Some(source),
            Repr::Protocol {
                error: ProtocolError::JsonParse { source, .. },
                ..
            } => Some(source.as_ref()),
            Repr::Protocol {
                error: ProtocolError::InvalidResponseUrl { source, .. },
                ..
            } => Some(source),
            Repr::Protocol {
                error: ProtocolError::HeaderConversion(source),
                ..
            } => Some(source),
            Repr::Protocol {
                error: ProtocolError::InvalidResponseHeaderValue(source),
                ..
            } => Some(source),
            Repr::Protocol {
                error:
                    ProtocolError::InvalidChunkFormat {
                        source: Some(source),
                        ..
                    },
                ..
            } => Some(source.as_ref()),
            Repr::Internal {
                error: InternalError::FutureJoin(source),
                ..
            } => Some(source),
            #[cfg(feature = "put")]
            Repr::Io { error, .. } => error.source(),
            #[cfg(feature = "put")]
            Repr::Internal {
                error: InternalError::RandomUnavailable(source),
                ..
            } => Some(source),
            Repr::BindEncode {
                source: Some(source),
                ..
            } => Some(source.as_ref()),
            Repr::Protocol {
                error: ProtocolError::RowsetParse(_),
                ..
            } => None,
            Repr::Schema(_) => None,
            Repr::CellDecode(error) => StdError::source(error),
            Repr::CustomPlan(error) => StdError::source(error),
            Repr::RowConversion(error) => StdError::source(error),
            _ => None,
        }
    }
}

#[cfg(feature = "put")]
impl Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileRead { path, .. } => write!(f, "failed to read local file {path}"),
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "local file {path} is {size} bytes, above the {limit} byte upload limit"
            ),
            Self::DuplicateTarget {
                target,
                first,
                second,
            } => write!(
                f,
                "local files {first} and {second} would both be uploaded as {target}"
            ),
            Self::NoMatch { pattern } => write!(f, "no local files match {pattern}"),
            Self::InvalidPattern { pattern, message } => {
                write!(f, "invalid local file pattern {pattern}: {message}")
            }
            Self::NotAFile { path } => write!(f, "{path} does not name a local file"),
            Self::UnsupportedCompression { path, compression } => write!(
                f,
                "local file {path} is {compression}-compressed, which Snowflake cannot ingest"
            ),
            Self::Compress { path, .. } => write!(f, "failed to compress {path}"),
            #[cfg(test)]
            Self::StageWrite { path, .. } => write!(f, "failed to write staged file {path}"),
        }
    }
}

#[cfg(feature = "put")]
impl IoError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::FileRead { source, .. } | Self::Compress { source, .. } => Some(source),
            #[cfg(test)]
            Self::StageWrite { source, .. } => Some(source),
            Self::FileTooLarge { .. }
            | Self::DuplicateTarget { .. }
            | Self::NoMatch { .. }
            | Self::InvalidPattern { .. }
            | Self::NotAFile { .. }
            | Self::UnsupportedCompression { .. } => None,
        }
    }
}
