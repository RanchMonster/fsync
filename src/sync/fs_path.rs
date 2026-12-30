use std::path::Path;
use std::{io::Write, path::PathBuf};

use postcard::experimental::max_size::MaxSize;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

/// The max path length for a fsync path.
/// This matchs macos, most open BSD systems, and is well below the max path of linux.
/// That said the path length should actual be less then that since this paths are reltive to there
/// tree.
const MAX_PATH_LENGTH: usize = 1024;

/// The max length of a single file name in a fsync path.
/// This matches the name length limit of Windows and most Unix filesystems.
pub const MAX_NAME_LENGTH: usize = 255;

#[derive(Debug, Error, PartialEq, Eq)]
pub(super) enum FsyncPathError {
   #[error("path exceeds the maximum fsync path length")]
   TooLong,
   #[error("path name exceeds the maximum fsync name length")]
   NameTooLong,
}

/// Policy knob: characters that are unsafe on either Windows or Unix.
/// `%` is intentionally unsafe so encoded sequences stay unambiguous.
const fn is_safe_char(ch: char) -> bool {
   ch != '%' && !ch.is_control() && !matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*')
}

const fn is_uppercase_hex_digit(byte: u8) -> bool {
   byte.is_ascii_digit() || (byte >= b'A' && byte <= b'F')
}

fn validate_sanitized_path(path: &str) -> Result<(), &'static str> {
   let bytes = path.as_bytes();
   let mut index = 0;
   while index < bytes.len() {
      if bytes[index] == b'%' {
         if bytes.get(index + 1) == Some(&b'u') {
            if index + 6 > bytes.len()
               || !bytes[index + 2..index + 6]
                  .iter()
                  .all(|&byte| is_uppercase_hex_digit(byte))
            {
               return Err("fsync path has an invalid percent escape");
            }
            index += 6;
         } else {
            if index + 3 > bytes.len()
               || !bytes[index + 1..index + 3]
                  .iter()
                  .all(|&byte| is_uppercase_hex_digit(byte))
            {
               return Err("fsync path has an invalid percent escape");
            }
            index += 3;
         }
      } else {
         let ch = path[index..]
            .chars()
            .next()
            .ok_or("fsync path is not valid UTF-8")?;
         if !is_safe_char(ch) {
            return Err("fsync path contains an unsafe character");
         }
         index += ch.len_utf8();
      }
   }
   Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, MaxSize)]
pub(super) struct FsyncSafePath([u8; MAX_PATH_LENGTH]);

impl FsyncSafePath {
   /// Sanitizes a path into a cross-platform, percent-encoded `FsyncSafePath`.
   ///
   /// Unsafe characters and `%` are encoded as `%XX`. Unpaired UTF-16
   /// surrogates on Windows are encoded as `%uXXXX`. Valid UTF-8/Unicode is
   /// preserved, and invalid UTF-8 bytes on Unix are encoded byte-by-byte.
   ///
   /// The result is always valid UTF-8, so `path.to_str()` is `Some`.
   ///
   /// # Policy
   ///
   /// Unsafe characters are `%`, control characters, and
   /// `< > : " \ | ? *`.
   ///
   /// # Limitations
   ///
   /// This does not handle Windows reserved names (`CON`, `NUL`, ...),
   /// trailing spaces or periods, case-insensitive collisions, Unicode
   /// normalization, or path traversal (`..`).
   pub(super) fn new<P: AsRef<Path>>(path: P) -> Result<Self, FsyncPathError> {
      let path = path.as_ref();
      let mut out: Vec<u8> = Vec::new();
      #[cfg(not(debug_assertions))]
      compile_error!("Rewrite this to do it on stack to save processing power and time");
      #[cfg(unix)]
      {
         // Unix filenames are raw bytes, not guaranteed UTF-8.
         let bytes = path.as_os_str().as_bytes();
         let mut i = 0;
         while i < bytes.len() {
            match std::str::from_utf8(&bytes[i..]) {
               Ok(s) => {
                  for ch in s.chars() {
                     if is_safe_char(ch) {
                        // Keep safe Unicode as UTF-8 bytes.
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                     } else {
                        // Encode each UTF-8 byte of the unsafe character.
                        for &b in ch.encode_utf8(&mut [0u8; 4]).as_bytes() {
                           write!(out, "%{:02X}", b).expect("write is infallible in this context");
                        }
                     }
                  }
                  break;
               }
               Err(e) => {
                  // Preserve valid UTF-8 prefix, encode invalid bytes.
                  let valid_up_to = i + e.valid_up_to();

                  if valid_up_to > i {
                     let s = std::str::from_utf8(&bytes[i..valid_up_to]).unwrap();
                     for ch in s.chars() {
                        if is_safe_char(ch) {
                           let mut buf = [0u8; 4];
                           out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        } else {
                           for &b in ch.encode_utf8(&mut [0u8; 4]).as_bytes() {
                              write!(out, "%{:02X}", b)
                                 .expect("write is infallible in this context");
                           }
                        }
                     }
                     i = valid_up_to;
                  }

                  let err_len = e.error_len().unwrap_or(1).min(bytes.len() - i);

                  for &b in &bytes[i..i + err_len] {
                     write!(out, "%{:02X}", b).expect("write is infallible in this context");
                  }
                  i += err_len;
               }
            }
         }
      }
      #[cfg(windows)]
      {
         // Windows filenames are UTF-16; decode and re-encode as UTF-8.
         for res in char::decode_utf16(path.as_os_str().encode_wide()) {
            match res {
               Ok(ch) if is_safe_char(ch) => {
                  let mut buf = [0u8; 4];
                  out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
               }
               Ok(ch) => {
                  for &b in ch.encode_utf8(&mut [0u8; 4]).as_bytes() {
                     write!(out, "%{:02X}", b).expect("write is infallible in this context");
                  }
               }
               Err(e) => write!(out, "%u{:04X}", e.unpaired_surrogate())
                  .expect("write is infallible in this context"),
            }
         }
      }

      if out.len() > MAX_PATH_LENGTH {
         return Err(FsyncPathError::TooLong);
      }

      if out
         .split(|&byte| byte == b'/')
         .any(|name| name.len() > MAX_NAME_LENGTH)
      {
         return Err(FsyncPathError::NameTooLong);
      }

      let mut buffer = [0u8; MAX_PATH_LENGTH];
      buffer[..out.len()].copy_from_slice(&out);
      Ok(Self(buffer))
   }

   fn from_serialized_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
      if bytes.len() != MAX_PATH_LENGTH {
         return Err("fsync path must be the maximum path length");
      }

      let end = bytes
         .iter()
         .position(|&byte| byte == 0)
         .unwrap_or(MAX_PATH_LENGTH);
      if bytes[end..].iter().any(|&byte| byte != 0) {
         return Err("fsync path padding must be zeroed");
      }

      let path = std::str::from_utf8(&bytes[..end]).map_err(|_| "fsync path is not valid UTF-8")?;
      if path.split('/').any(|name| name.len() > MAX_NAME_LENGTH) {
         return Err("fsync path name exceeds the maximum name length");
      }
      validate_sanitized_path(path)?;

      let buffer: [u8; MAX_PATH_LENGTH] = bytes
         .try_into()
         .map_err(|_| "fsync path must be the maximum path length")?;
      Ok(Self(buffer))
   }

   fn as_str(&self) -> &str {
      self.as_ref()
   }
}

impl AsRef<str> for FsyncSafePath {
   fn as_ref(&self) -> &str {
      let end = self
         .0
         .iter()
         .position(|&byte| byte == 0)
         .unwrap_or(MAX_PATH_LENGTH);
      let sanitized = std::str::from_utf8(&self.0[..end]).expect("sanitized path is valid UTF-8");
      debug_assert!(!sanitized.contains('\0'));
      sanitized
   }
}

impl Serialize for FsyncSafePath {
   fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
   where
      S: serde::Serializer,
   {
      serializer.serialize_bytes(&self.0)
   }
}
impl<'de> Deserialize<'de> for FsyncSafePath {
   fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
   where
      D: serde::Deserializer<'de>,
   {
      struct FsyncSafePathVisitor;

      impl<'de> serde::de::Visitor<'de> for FsyncSafePathVisitor {
         type Value = FsyncSafePath;

         fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a fixed-size fsync safe path")
         }

         fn visit_bytes<E>(self, bytes: &[u8]) -> Result<Self::Value, E>
         where
            E: serde::de::Error,
         {
            FsyncSafePath::from_serialized_bytes(bytes).map_err(E::custom)
         }
      }

      deserializer.deserialize_bytes(FsyncSafePathVisitor)
   }
}

#[cfg(test)]
mod tests {
   use super::*;
   use crate::sync::Event;
   use std::ffi::OsString;
   #[cfg(unix)]
   use std::os::unix::ffi::OsStringExt;
   use std::path::PathBuf;

   #[test]
   fn encodes_windows_invalid_chars() {
      let path = PathBuf::from("a<b>c:d\"e|f?g*h\\i");
      assert_eq!(
         FsyncSafePath::new(path).unwrap().as_str(),
         "a%3Cb%3Ec%3Ad%22e%7Cf%3Fg%2Ah%5Ci"
      );
   }

   #[test]
   fn encodes_percent() {
      assert_eq!(FsyncSafePath::new("a%b").unwrap().as_str(), "a%25b");
   }

   #[test]
   fn encodes_control_chars() {
      assert_eq!(FsyncSafePath::new("a\0b\nc").unwrap().as_str(), "a%00b%0Ac");
   }

   #[test]
   fn keeps_unicode() {
      assert_eq!(
         FsyncSafePath::new("café/日本/🦀").unwrap().as_str(),
         "café/日本/🦀"
      );
   }

   #[test]
   fn keeps_safe_punctuation() {
      assert_eq!(
         FsyncSafePath::new("a b.c-d_e").unwrap().as_str(),
         "a b.c-d_e"
      );
   }

   #[test]
   fn empty_path() {
      assert_eq!(FsyncSafePath::new("").unwrap().as_str(), "");
   }

   #[test]
   fn rejects_too_long_paths() {
      let path = vec!["a".repeat(MAX_NAME_LENGTH); 5].join("/");
      assert!(matches!(
         FsyncSafePath::new(path),
         Err(FsyncPathError::TooLong)
      ));

      let path = format!(
         "{}/{}/{}/{}/{}",
         "a".repeat(MAX_NAME_LENGTH),
         "b".repeat(MAX_NAME_LENGTH),
         "c".repeat(MAX_NAME_LENGTH),
         "d".repeat(MAX_NAME_LENGTH - 1),
         "e"
      );
      assert_eq!(
         FsyncSafePath::new(path).unwrap().as_str().len(),
         MAX_PATH_LENGTH
      );
   }

   #[test]
   fn rejects_paths_that_expand_over_max_length() {
      let path = "<".repeat(MAX_PATH_LENGTH / 3 + 1);
      assert!(matches!(
         FsyncSafePath::new(path),
         Err(FsyncPathError::TooLong)
      ));
   }

   #[test]
   fn rejects_too_long_names() {
      let path = "a".repeat(MAX_NAME_LENGTH + 1);
      assert!(matches!(
         FsyncSafePath::new(path),
         Err(FsyncPathError::NameTooLong)
      ));

      let path = "a".repeat(MAX_NAME_LENGTH);
      assert_eq!(
         FsyncSafePath::new(path).unwrap().as_str().len(),
         MAX_NAME_LENGTH
      );
   }

   #[test]
   fn rejects_names_that_expand_over_max_length() {
      let path = "<".repeat(MAX_NAME_LENGTH / 3 + 1);
      assert!(matches!(
         FsyncSafePath::new(path),
         Err(FsyncPathError::NameTooLong)
      ));
   }

   #[cfg(unix)]
   #[test]
   fn encodes_invalid_utf8() {
      let path = PathBuf::from(OsString::from_vec(vec![0x61, 0xFF, 0x62]));
      assert_eq!(FsyncSafePath::new(path).unwrap().as_str(), "a%FFb");
   }

   #[cfg(windows)]
   #[test]
   fn encodes_unpaired_surrogate() {
      let path = PathBuf::from(OsString::from_wide(&[0xD800]));
      assert_eq!(FsyncSafePath::new(path).unwrap().as_str(), "%uD800");
   }

   #[test]
   fn deserializes_serialized_path() {
      let path = FsyncSafePath::new("a<b/日本/🦀").unwrap();
      let bytes = postcard::to_allocvec(&path).unwrap();
      let decoded: FsyncSafePath = postcard::from_bytes(&bytes).unwrap();
      assert_eq!(decoded.as_str(), path.as_str());
   }

   #[test]
   fn rejects_invalid_serialized_paths() {
      let bytes = postcard::to_allocvec(&vec![0u8; 10]).unwrap();
      assert!(postcard::from_bytes::<FsyncSafePath>(&bytes).is_err());

      let mut buffer = [0u8; MAX_PATH_LENGTH];
      buffer[0] = b'a';
      buffer[1] = 0;
      buffer[2] = b'b';
      let bytes = postcard::to_allocvec(&buffer.to_vec()).unwrap();
      assert!(postcard::from_bytes::<FsyncSafePath>(&bytes).is_err());

      let mut buffer = [0u8; MAX_PATH_LENGTH];
      buffer[0] = b'%';
      buffer[1] = b'2';
      buffer[2] = b'5';
      let bytes = postcard::to_allocvec(&buffer.to_vec()).unwrap();
      assert!(postcard::from_bytes::<FsyncSafePath>(&bytes).is_ok());

      let mut buffer = [0u8; MAX_PATH_LENGTH];
      buffer[0] = b'<';
      let bytes = postcard::to_allocvec(&buffer.to_vec()).unwrap();
      assert!(postcard::from_bytes::<FsyncSafePath>(&bytes).is_err());
   }

   #[test]
   fn serde_sanitizes_paths() {
      let insertion = Event::Insert {
         target: FsyncSafePath::new("a<b").unwrap(),
         position: 1,
         size: 2,
      };
      let bytes = postcard::to_allocvec(&insertion).unwrap();
      let Event::Insert {
         target,
         position,
         size,
      } = postcard::from_bytes(&bytes).unwrap()
      else {
         panic!("expected insertion event");
      };
      assert_eq!(target.as_str(), "a%3Cb");
      assert_eq!(position, 1);
      assert_eq!(size, 2);

      let deletion = Event::Delete {
         target: FsyncSafePath::new("a:b").unwrap(),
         start: 1,
         end: 2,
      };
      let bytes = postcard::to_allocvec(&deletion).unwrap();
      let Event::Delete { target, start, end } = postcard::from_bytes(&bytes).unwrap() else {
         panic!("expected deletion event");
      };
      assert_eq!(target.as_str(), "a%3Ab");
      assert_eq!(start, 1);
      assert_eq!(end, 2);

      let rename = Event::Rename {
         from: FsyncSafePath::new("a?b").unwrap(),
         to: FsyncSafePath::new("c*d").unwrap(),
      };
      let bytes = postcard::to_allocvec(&rename).unwrap();
      let Event::Rename { from, to } = postcard::from_bytes(&bytes).unwrap() else {
         panic!("expected rename event");
      };
      assert_eq!(from.as_str(), "a%3Fb");
      assert_eq!(to.as_str(), "c%2Ad");

      let remove = Event::Remove(FsyncSafePath::new("a|b").unwrap());
      let bytes = postcard::to_allocvec(&remove).unwrap();
      let Event::Remove(path) = postcard::from_bytes(&bytes).unwrap() else {
         panic!("expected remove event");
      };
      assert_eq!(path.as_str(), "a%7Cb");
   }
}
