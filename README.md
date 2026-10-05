# Snowflake Connector for Rust

[![test](https://github.com/estie-inc/snowflake-connector-rs/actions/workflows/test.yml/badge.svg)](https://github.com/estie-inc/snowflake-connector-rs/actions/workflows/test.yml)
[![Crates.io](https://img.shields.io/crates/v/snowflake-connector-rs)](https://crates.io/crates/snowflake-connector-rs)

A Rust client for Snowflake, which enables you to connect to Snowflake and run queries.

## Usage

```rust
#[derive(Debug, PartialEq, snowflake_connector_rs::FromRow)]
struct ExampleRow {
    id: i64,
    value: String,
}

let session_config = SessionConfig::new()
    .with_role("ROLE")
    .with_warehouse("WAREHOUSE")
    .with_database("DATABASE")
    .with_schema("SCHEMA");

let query_config = QueryConfig::new()
    // Client-side timeout for obtaining a query response.
    .with_query_response_timeout(std::time::Duration::from_secs(60));

let client = Client::new(
    ClientConfig::new(
        "USERNAME",
        "ACCOUNT",
        AuthConfig::password("PASSWORD"),
    )
    .with_session(session_config)
    .with_query(query_config),
)?;
let session = client.create_session().await?;

session
    .query("CREATE TEMPORARY TABLE example (id NUMBER, value STRING)")
    .await?;
session
    .query("INSERT INTO example (id, value) VALUES (1, 'hello'), (2, 'world')")
    .await?;

// The following SELECT examples show alternative consumption styles.
// In application code, choose the one that fits your use case.

let dynamic_rows = session
    .query("SELECT id, value FROM example ORDER BY id")
    .await?
    .collect::<Vec<_>>()
    .await?;
assert_eq!(dynamic_rows.len(), 2);

let rows = session
    .query_as("SELECT id, value FROM example ORDER BY id")
    .await?
    .collect::<Vec<ExampleRow>>()
    .await?;
assert_eq!(
    rows,
    vec![
        ExampleRow {
            id: 1,
            value: "hello".to_string(),
        },
        ExampleRow {
            id: 2,
            value: "world".to_string(),
        },
    ]
);

let typed_table = session
    .query_as::<ExampleRow, _>("SELECT id, value FROM example ORDER BY id")
    .await?
    .collect_table()
    .await?;
assert_eq!(typed_table.row_count(), 2);

let mut result = session
    .query_as::<ExampleRow, _>("SELECT id, value FROM example ORDER BY id")
    .await?;
while let Some(table) = result.next_table().await? {
    for row in table.rows() {
        let row = row?;
        println!("{row:?}");
    }
}
```

## Authentication

The authentication method is chosen with `AuthConfig`, passed to `ClientConfig::new`.

### Key-pair

Key-pair (JWT) authentication. Recommended for programmatic and unattended access. Requires the `key-pair-auth` feature (enabled by default).

```rust
use snowflake_connector_rs::{KeyPairConfig, AuthConfig};

// Encrypted PKCS#8 PEM, with its passphrase:
let auth = AuthConfig::key_pair(
    KeyPairConfig::from_encrypted_pem(pem, b"passphrase".to_vec()),
);

// Unencrypted PKCS#8 PEM:
let auth = AuthConfig::key_pair(KeyPairConfig::from_pem(pem));
```

### OAuth

Authenticate with a Snowflake OAuth access token. Acquiring and refreshing the token is the caller's responsibility.

```rust
use snowflake_connector_rs::AuthConfig;

let auth = AuthConfig::oauth("OAUTH_ACCESS_TOKEN");
```

### Password and MFA

Snowflake enforces MFA for password sign-ins. Without a passcode, login relies on an out-of-band approval (for example a Duo push) that must be approved interactively, so plain password auth is unsuitable for unattended use — prefer key-pair or OAuth there.

```rust
use snowflake_connector_rs::{PasswordConfig, AuthConfig};

// Plain password (an interactive MFA approval may still be required).
let auth = AuthConfig::password("PASSWORD");

// TOTP passcode sent as a separate value.
let auth = AuthConfig::password(
    PasswordConfig::new("PASSWORD").with_passcode("123456"),
);

// Or the passcode already appended to the password.
let auth = AuthConfig::password(
    PasswordConfig::new("PASSWORD123456").with_passcode_in_password(),
);
```

The MFA token cache is not supported, so an MFA factor may be requested on every connection.

### External browser SSO (experimental)

> [!NOTE]
> The `external-browser-sso` feature is experimental.
> The implementation and API may change in future releases, and stability or backward compatibility is not guaranteed.
> Use this feature with caution in production environments.
> Please open an issue for bugs or feature requests.

Requires the `external-browser-sso` feature. Typical configurations:

- Local default (auto browser launch, localhost callback, auto-picked port)
   ```rust
   use snowflake_connector_rs::{ExternalBrowserConfig, AuthConfig};
   let auth = AuthConfig::external_browser(ExternalBrowserConfig::default());
   ```
- Docker/container setup (manual open with explicit callback bind address/port)
   ```rust
    use std::net::Ipv4Addr;
    use snowflake_connector_rs::{BrowserLaunchMode, ExternalBrowserConfig, AuthConfig};
    let external_browser = ExternalBrowserConfig::callback_listener(
        BrowserLaunchMode::Manual,
        Ipv4Addr::UNSPECIFIED.into(),
        3037,
    );
    let auth = AuthConfig::external_browser(external_browser);
    ```
- Without callback listener mode (manual redirected URL input)
   ```rust
    use std::num::NonZeroU16;
    use snowflake_connector_rs::{BrowserLaunchMode, ExternalBrowserConfig, AuthConfig};
    let redirect_port = NonZeroU16::new(3037).unwrap();
    let external_browser =
        ExternalBrowserConfig::manual_redirect(BrowserLaunchMode::Manual, redirect_port);
    let auth = AuthConfig::external_browser(external_browser);
    ```

For Docker/container setup, make sure that:

- your Snowflake OAuth redirect URI allows the same callback port (for example `3037`), and
- the callback port is mapped to the host (for example `-p 3037:3037` or equivalent in Compose).

`0.0.0.0` binds on all interfaces in the container. Use the minimum required network exposure for your environment.

In `ManualRedirect` mode:

- no local server is started, so `localhost:<redirect_port>` is not actually listened on by this connector.
- a non-zero `redirect_port` is still required because Snowflake uses `BROWSER_MODE_REDIRECT_PORT` to construct the browser redirect URL.
- the browser may show a connection error page at `localhost:<redirect_port>` after login; copy that redirected URL and paste it into the terminal prompt so the connector can extract the token.

## Configuration

### Custom endpoint

To override the default Snowflake endpoint (e.g. for testing or non-default network setups):

```rust
use url::Url;
let auth = AuthConfig::password("PASSWORD");
let endpoint = EndpointConfig::custom_base_url(
    Url::parse("https://custom-host.example.com").unwrap(),
);
let client = Client::new(
    ClientConfig::new("USERNAME", "ACCOUNT", auth)
        .with_endpoint(endpoint),
)?;
```

### Proxy

To route requests through an HTTP proxy:

```rust
use url::Url;
let auth = AuthConfig::password("PASSWORD");
let proxy = ProxyConfig::new(
    Url::parse("http://proxy.example.com:8080").unwrap(),
)
.with_basic_auth("proxy_user", "proxy_pass");

let transport = TransportConfig::new().with_proxy(proxy);
let client = Client::new(
    ClientConfig::new("USERNAME", "ACCOUNT", auth)
        .with_transport(transport),
)?;
```

## Uploading files with PUT

With the `put` feature enabled, `PUT` runs as an ordinary statement and returns the
same eight columns every Snowflake driver reports:

```rust
let rows = session
    .query("PUT file:///tmp/data.csv @~/staging")
    .await?
    .collect::<Vec<_>>()
    .await?;

session
    .query("COPY INTO example FROM @~/staging/data.csv.gz FILE_FORMAT = (TYPE = CSV)")
    .await?;
```

The result columns are `source`, `target`, `source_size`, `target_size`,
`source_compression`, `target_compression`, `status` and `message`, so they can also be
decoded into a type:

```rust
#[derive(snowflake_connector_rs::FromRow)]
struct Uploaded {
    source: String,
    target: String,
    source_size: i64,
    target_size: i64,
    status: String,
}

let uploaded = session
    .query_as::<Uploaded, _>("PUT file:///tmp/data.csv @~/staging")
    .await?
    .collect::<Vec<Uploaded>>()
    .await?;
```

Snowflake does not accept the file contents itself: it answers a `PUT` with credentials
for the stage's storage backend, and the connector uploads the file there directly.
Internal stages (`@~`, `@%table`, named stages) are client-side encrypted, so files are
compressed, encrypted and only then uploaded.

Behaviour worth knowing:

- Glob patterns are expanded locally, so `PUT file:///exports/*.csv @stage` uploads every
  match and returns one row per file, with `source` holding the file's base name. As in
  the other drivers, `*` does not match hidden files, and `file://~/...` and relative
  paths resolve against the home and working directories.
- Files upload up to `PARALLEL` at a time (Snowflake's default is 4). Every file is
  checked locally first, so a missing file or a name collision fails the statement
  before anything is uploaded.
- A file that fails to upload fails the whole statement with an error naming it, as the
  other drivers do by default. Files uploaded before the failure stay in the stage.
- `OVERWRITE` defaults to `FALSE`: a file whose target name is already in the stage is
  left alone and reported as `SKIPPED`, so re-running a failed load only uploads what is
  missing. Add `OVERWRITE = TRUE` to replace staged files.
- Files are gzipped and gain a `.gz` suffix unless they are already compressed, in which
  case they are uploaded unchanged. Compression is recognised by extension, then by the
  file's first bytes; a text extension such as `.csv` always means uncompressed. Set
  `AUTO_COMPRESS = FALSE` to upload as-is. Two
  files that would land on the same target name, such as `a.csv` and `a.csv.gz`, are
  rejected rather than one silently replacing the other.
- Stage credentials are short-lived. If they expire partway through a long upload, the
  connector re-issues the `PUT` for fresh ones, as the other drivers do.
- Uploads are held in memory, so files above 256 MiB are rejected with an explicit error,
  and parallel uploads share a memory budget so large files do not multiply the footprint.
  Multipart upload is not implemented yet.
- Supported stage backends are S3, Azure Blob Storage and GCS (with a downscoped access
  token). GCS stages that issue presigned URLs are not supported.
- `GET` (downloading from a stage) is not implemented and reports an explicit error.

**Cancellation safety:** the Snowflake statement has already completed by the time the
upload starts, so [`QueryCanceller`] cannot stop an upload in flight. Each file is written
with a single request that the storage backend applies atomically, so dropping the future
never leaves a partial object, but it can leave some of a glob's files uploaded and the
rest not.

[`QueryCanceller`]: https://docs.rs/snowflake-connector-rs/latest/snowflake_connector_rs/struct.QueryCanceller.html

## Cargo features

- `derive` (enabled by default): re-exports the `FromRow` derive macro.
- `key-pair-auth` (enabled by default): key-pair (JWT) authentication.
- `external-browser-sso`: external browser SSO authentication (experimental; see above).
- `put`: uploading local files to a stage with `PUT` (see above).
- `pkcs8-des`: support for DES-encrypted private keys.
- `pkcs8-3des`: support for 3DES-encrypted private keys.

`pkcs8-des` and `pkcs8-3des` exist only for legacy compatibility. DES and 3DES are considered insecure and should not be used for new keys.

## MSRV

The minimum supported Rust version (MSRV) is 1.88.
