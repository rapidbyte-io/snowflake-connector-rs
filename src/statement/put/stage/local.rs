use std::path::PathBuf;

use crate::{error::IoError, statement::wire::put::WireStageInfo};

use super::UploadObject;

/// A stage backed by a local directory, used by test deployments.
pub(in crate::statement::put) struct LocalStage {
    directory: PathBuf,
}

impl LocalStage {
    pub(in crate::statement::put) fn new(info: &WireStageInfo) -> Self {
        Self {
            directory: PathBuf::from(&info.location),
        }
    }

    pub(in crate::statement::put) fn write(
        &self,
        object: &UploadObject<'_>,
    ) -> std::result::Result<(), IoError> {
        let target = self.directory.join(object.file_name);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| IoError::stage_write(parent.to_string_lossy(), error))?;
        }
        std::fs::write(&target, &object.body)
            .map_err(|error| IoError::stage_write(target.to_string_lossy(), error))
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::{Error, ErrorKind, statement::put::stage::tests::stage_info};

    #[test]
    fn writing_places_the_bytes_under_the_stage_directory() {
        let directory =
            std::env::temp_dir().join(format!("snowflake-put-local-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let stage = LocalStage::new(&stage_info("LOCAL_FS", &directory.to_string_lossy()));

        stage
            .write(&UploadObject {
                file_name: "data.csv.gz",
                body: b"payload".to_vec(),
                digest_b64: "digest",
                encryption: None,
                content_encoding: Some("gzip"),
            })
            .unwrap();

        assert_eq!(
            std::fs::read(directory.join("data.csv.gz")).unwrap(),
            b"payload"
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn a_write_failure_is_an_io_error_naming_the_path() {
        let stage = LocalStage::new(&stage_info("LOCAL_FS", "/proc/nonexistent-stage-dir"));

        let error: Error = stage
            .write(&UploadObject {
                file_name: "data.csv",
                body: b"payload".to_vec(),
                digest_b64: "digest",
                encryption: None,
                content_encoding: None,
            })
            .unwrap_err()
            .into();

        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.to_string().contains("failed to write staged file"));
    }
}
