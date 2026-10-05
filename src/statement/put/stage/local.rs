use std::path::PathBuf;

use crate::{error::IoError, statement::wire::put::WireStageInfo};

use super::UploadObject;

/// A stage backed by a local directory.
///
/// Only Snowflake's internal test deployments answer with one, so it exists here to let the upload pipeline be
/// exercised end to end without a cloud backend; outside tests the stage type is refused.
pub(in crate::statement::put) struct LocalStage {
    directory: PathBuf,
}

impl LocalStage {
    pub(in crate::statement::put) fn new(info: &WireStageInfo) -> Self {
        Self {
            directory: PathBuf::from(&info.location),
        }
    }

    pub(in crate::statement::put) async fn exists(&self, file_name: &str) -> bool {
        tokio::fs::try_exists(self.directory.join(file_name))
            .await
            .unwrap_or(false)
    }

    pub(in crate::statement::put) async fn write(
        &self,
        object: &UploadObject<'_>,
    ) -> std::result::Result<(), IoError> {
        let target = self.directory.join(object.file_name);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| IoError::stage_write(parent.to_string_lossy(), error))?;
        }
        tokio::fs::write(&target, &object.body)
            .await
            .map_err(|error| IoError::stage_write(target.to_string_lossy(), error))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use uuid::Uuid;

    use super::*;
    use crate::{Error, ErrorKind, statement::put::stage::tests::stage_info};

    #[tokio::test]
    async fn writing_places_the_bytes_under_the_stage_directory() {
        let directory =
            std::env::temp_dir().join(format!("snowflake-put-local-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let stage = LocalStage::new(&stage_info("LOCAL_FS", &directory.to_string_lossy()));

        stage
            .write(&UploadObject {
                file_name: "data.csv.gz",
                body: Bytes::from_static(b"payload"),
                digest_b64: "digest",
                encryption: None,
            })
            .await
            .unwrap();

        assert_eq!(
            std::fs::read(directory.join("data.csv.gz")).unwrap(),
            b"payload"
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    #[tokio::test]
    async fn a_write_failure_is_an_io_error_naming_the_path() {
        let stage = LocalStage::new(&stage_info("LOCAL_FS", "/proc/nonexistent-stage-dir"));

        let error: Error = stage
            .write(&UploadObject {
                file_name: "data.csv",
                body: Bytes::from_static(b"payload"),
                digest_b64: "digest",
                encryption: None,
            })
            .await
            .unwrap_err()
            .into();

        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.to_string().contains("failed to write staged file"));
    }
}
