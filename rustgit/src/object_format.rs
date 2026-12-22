//! Repository-selected Git object hashing. The hash algorithm applies to
//! object names, embedded object references, and pack/index checksums.
use std::{fs, io, path::Path};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ObjectFormat {
    #[default]
    Sha1,
    Sha256,
}

impl ObjectFormat {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub const fn hex_len(self) -> usize {
        self.byte_len() * 2
    }

    pub const fn zero_oid(self) -> &'static str {
        match self {
            Self::Sha1 => "0000000000000000000000000000000000000000",
            Self::Sha256 => "0000000000000000000000000000000000000000000000000000000000000000",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn valid_oid(self, oid: &str) -> bool {
        oid.len() == self.hex_len() && oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    pub fn hasher(self) -> ObjectHasher {
        match self {
            Self::Sha1 => ObjectHasher::Sha1(<sha1::Sha1 as sha1::Digest>::new()),
            Self::Sha256 => ObjectHasher::Sha256(<sha2::Sha256 as sha2::Digest>::new()),
        }
    }

    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        let mut hash = self.hasher();
        hash.update(bytes);
        hash.finalize()
    }

    pub fn hash_hex(self, bytes: &[u8]) -> String {
        self.digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Read the repository's own format, including an empty repository.
    /// Storage backends requiring a different filesystem layout are refused.
    /// A missing config denotes the original SHA-1 fixture/store layout.
    pub fn from_git_dir(git_dir: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(git_dir.join("commondir")) {
            Ok(_) => return Err(invalid("linked Git directory storage is unsupported")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let config = match fs::read_to_string(git_dir.join("config")) {
            Ok(config) => config,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::Sha1),
            Err(e) => return Err(e),
        };
        let mut section = String::new();
        let mut version = None;
        let mut format = None;
        let mut extensions = false;
        for raw in config.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.ends_with('\\') {
                return Err(invalid("continued Git config entries are unsupported"));
            }
            if line.starts_with('[') {
                let end = line
                    .find(']')
                    .ok_or_else(|| invalid("malformed Git config section"))?;
                let tail = line[end + 1..].trim();
                if !tail.is_empty() && !tail.starts_with('#') && !tail.starts_with(';') {
                    return Err(invalid("malformed Git config section"));
                }
                section = line[1..end].trim().to_ascii_lowercase();
                let root = section.split([' ', '\t', '.']).next().unwrap_or_default();
                if matches!(root, "include" | "includeif") {
                    return Err(invalid("Git config includes are unsupported"));
                }
                if matches!(root, "core" | "extensions") && section != root {
                    return Err(invalid("unsupported repository config subsection"));
                }
                continue;
            }
            if section != "core" && section != "extensions" {
                continue;
            }
            let (key, value) = line.split_once('=').unwrap_or((line, ""));
            let key = key.trim().to_ascii_lowercase();
            if section == "core" && key == "repositoryformatversion" {
                let value = scalar(value)?;
                if version
                    .replace(
                        value
                            .parse::<u32>()
                            .map_err(|_| invalid("invalid repository format version"))?,
                    )
                    .is_some()
                {
                    return Err(invalid("duplicate repository format version"));
                }
            } else if section == "extensions" {
                extensions = true;
                let value = scalar(value)?;
                match key.as_str() {
                    "objectformat" => {
                        let selected = Self::from_name(value)
                            .ok_or_else(|| invalid("unsupported Git object format"))?;
                        if format.replace(selected).is_some() {
                            return Err(invalid("duplicate Git object format"));
                        }
                    }
                    "refstorage" | "objectstorage" if value == "files" => {}
                    _ => return Err(invalid("unsupported Git repository extension")),
                }
            }
        }
        let version = version.unwrap_or(0);
        if version > 1 || (version == 0 && extensions) {
            return Err(invalid("unsupported Git repository format version"));
        }
        Ok(format.unwrap_or_default())
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

// The supported repository-format values are unescaped scalar tokens. Git
// accepts quoted tokens as well. Refuse ambiguous values rather than choosing
// an algorithm based on a config interpretation that could differ from Git.
fn scalar(value: &str) -> io::Result<&str> {
    let value = value.trim();
    if let Some(quoted) = value.strip_prefix('"') {
        let (token, tail) = quoted
            .split_once('"')
            .ok_or_else(|| invalid("unterminated Git config value"))?;
        let tail = tail.trim();
        if !tail.is_empty() && !tail.starts_with('#') && !tail.starts_with(';') {
            return Err(invalid("invalid Git config value"));
        }
        if token.contains('\\') {
            return Err(invalid("escaped Git format value is unsupported"));
        }
        return Ok(token);
    }
    let token = value.split(['#', ';']).next().unwrap_or_default().trim();
    if token.contains(['"', '\\']) || token.is_empty() {
        return Err(invalid("invalid Git format value"));
    }
    Ok(token)
}

pub enum ObjectHasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

impl ObjectHasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(hash) => sha1::Digest::update(hash, data),
            Self::Sha256(hash) => sha2::Digest::update(hash, data),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha1(hash) => sha1::Digest::finalize(hash).to_vec(),
            Self::Sha256(hash) => sha2::Digest::finalize(hash).to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_matches_stock_git_and_refuses_unsupported_repositories() {
        let temp = tempfile::tempdir().unwrap();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let repo = temp.path().join(format.name());
            let output = std::process::Command::new("git")
                .args([
                    "-c",
                    "init.defaultRefFormat=files",
                    "-c",
                    "init.defaultRefStorageFormat=files",
                    "init",
                    "--bare",
                    "--object-format",
                    format.name(),
                ])
                .arg(&repo)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(ObjectFormat::from_git_dir(&repo).unwrap(), format);
            let blob = b"blob 0\0";
            let actual = format.hash_hex(blob);
            let expected = std::process::Command::new("git")
                .arg("--git-dir")
                .arg(&repo)
                .args(["hash-object", "--stdin"])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(expected.status.success());
            assert_eq!(actual, String::from_utf8(expected.stdout).unwrap().trim());
            assert!(format.valid_oid(&actual));
            assert!(format.valid_oid(format.zero_oid()));
            assert!(!format.valid_oid(&"0".repeat(format.hex_len() + 1)));
        }
        let linked = temp.path().join("linked");
        fs::create_dir(&linked).unwrap();
        fs::write(linked.join("commondir"), "../sha256\n").unwrap();
        assert!(ObjectFormat::from_git_dir(&linked).is_err());
        let git_dir = temp.path().join("sha256");
        fs::write(git_dir.join("config"), "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\nrefstorage = reftable\n").unwrap();
        assert!(ObjectFormat::from_git_dir(&git_dir).is_err());
        fs::write(
            git_dir.join("config"),
            "[core]\nrepositoryformatversion = 0\n[extensions]\nobjectformat = sha256\n",
        )
        .unwrap();
        assert!(ObjectFormat::from_git_dir(&git_dir).is_err());
    }
}
