use std::{error::Error as StdError, sync::Arc};

use reqwest::header::InvalidHeaderValue;
use tokio::task::JoinError;

use super::{CellDecodeError, CustomPlanError, RowConversionError, RowsetParseError, SchemaError};

#[derive(Debug)]
pub(crate) enum Repr {
    Config(ConfigError),
    Auth(AuthError),
    Network {
        error: NetworkError,
        query_id: Option<Arc<str>>,
    },
    Server(ServerError),
    Cancelled(CancelledError),
    SessionExpired(SessionExpiredError),
    Timeout {
        error: TimeoutError,
        query_id: Option<Arc<str>>,
    },
    Protocol {
        error: ProtocolError,
        query_id: Option<Arc<str>>,
    },
    BindEncode {
        message: Box<str>,
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
    Schema(SchemaError),
    CellDecode(CellDecodeError),
    RowConversion(RowConversionError),
    CustomPlan(CustomPlanError),
    Internal {
        error: InternalError,
        query_id: Option<Arc<str>>,
    },
    #[cfg(feature = "put")]
    Io {
        error: IoError,
        query_id: Option<Arc<str>>,
    },
    Other(Box<str>),
}

#[derive(Debug)]
pub(crate) enum ConfigError {
    InvalidUrl(Box<str>),
    HttpClientBuild(reqwest::Error),
}

#[derive(Debug)]
pub(crate) enum AuthError {
    LoginRejected {
        message: Option<Box<str>>,
    },
    #[cfg(feature = "key-pair-auth")]
    KeyParse(Box<dyn StdError + Send + Sync>),
    #[cfg(feature = "key-pair-auth")]
    DerParse(Box<dyn StdError + Send + Sync>),
    #[cfg(feature = "key-pair-auth")]
    JwtSign(Box<dyn StdError + Send + Sync>),
    #[cfg(feature = "external-browser-sso")]
    ExternalBrowser {
        message: Box<str>,
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
}

#[derive(Debug)]
pub(crate) enum NetworkError {
    Http(reqwest::Error),
    HttpStatus {
        status: u16,
        body_preview: Box<str>,
    },
    ChunkDownload {
        status: u16,
        body_preview: Box<str>,
    },
    #[cfg(feature = "put")]
    StageRequest {
        operation: StageOperation,
        /// The target object name, so a failure in a glob says which file it was.
        object: Box<str>,
        status: u16,
        body_preview: Box<str>,
    },
}

/// What a failed stage request was doing, so the error does not blame an upload for a failed existence check.
#[cfg(feature = "put")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StageOperation {
    Upload,
    ExistenceCheck,
}

#[derive(Debug)]
pub(crate) struct ServerError {
    pub(crate) code: Option<Box<str>>,
    pub(crate) message: Option<Box<str>>,
    pub(crate) query_id: Option<Arc<str>>,
}

#[derive(Debug)]
pub(crate) struct CancelledError {
    pub(crate) code: Option<Box<str>>,
    pub(crate) message: Option<Box<str>>,
    pub(crate) query_id: Option<Arc<str>>,
}

#[derive(Debug)]
pub(crate) struct SessionExpiredError {
    pub(crate) code: Option<Box<str>>,
    pub(crate) message: Option<Box<str>>,
    pub(crate) query_id: Option<Arc<str>>,
}

#[derive(Debug)]
pub(crate) enum TimeoutError {
    Request(reqwest::Error),
    Query,
    QueryCancel,
    #[cfg(feature = "external-browser-sso")]
    BrowserCallback,
}

#[derive(Debug)]
pub(crate) enum ProtocolError {
    JsonParse {
        source: Box<dyn StdError + Send + Sync>,
        body_preview: Box<str>,
    },
    InvalidResponseUrl {
        path: &'static str,
        value_preview: Box<str>,
        source: url::ParseError,
    },
    InvalidField {
        path: &'static str,
        reason: Box<str>,
    },
    MissingField {
        field: &'static str,
    },
    HeaderConversion(http::Error),
    InvalidResponseHeaderValue(InvalidHeaderValue),
    NoPollingUrlAsyncQuery,
    UnsupportedResultFormat(Box<str>),
    UnsupportedCommand(Box<str>),
    InvalidChunkFormat {
        message: Box<str>,
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
    RowsetParse(RowsetParseError),
}

/// Local filesystem failures raised while staging a file for upload.
#[cfg(feature = "put")]
#[derive(Debug)]
pub(crate) enum IoError {
    FileRead {
        path: Box<str>,
        source: std::io::Error,
    },
    FileTooLarge {
        path: Box<str>,
        size: u64,
        limit: u64,
    },
    /// Two selected files would be uploaded under the same target name.
    DuplicateTarget {
        target: Box<str>,
        first: Box<str>,
        second: Box<str>,
    },
    /// A glob pattern matched no files.
    NoMatch { pattern: Box<str> },
    InvalidPattern {
        pattern: Box<str>,
        message: Box<str>,
    },
    /// The statement's path names something other than a file, such as a directory or `/`.
    NotAFile { path: Box<str> },
    /// The file is compressed in a format Snowflake cannot ingest.
    UnsupportedCompression {
        path: Box<str>,
        compression: &'static str,
    },
    Compress {
        path: Box<str>,
        source: std::io::Error,
    },
    /// Writing to a local stage failed; such stages exist only in tests.
    #[cfg(test)]
    StageWrite {
        path: Box<str>,
        source: std::io::Error,
    },
}

#[derive(Debug)]
pub(crate) enum InternalError {
    FutureJoin(JoinError),
    /// The operating system's random number generator, needed for per-file encryption keys, failed.
    #[cfg(feature = "put")]
    RandomUnavailable(getrandom::Error),
}
