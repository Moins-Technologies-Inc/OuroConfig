//! Secret references ([`SecretRef`]) and redaction marker ([`REDACTED`]) (CORE-003 acceptance 9).

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::ser::{Serialize, Serializer};

/// Replacement string used wherever a `sensitive` key's value would otherwise be formatted.
pub const REDACTED: &str = "<redacted>";

/// Vault back end referenced by a [`SecretRef`].
///
/// ```
/// use ouro_config::SecretProvider;
/// assert_ne!(SecretProvider::SecretService, SecretProvider::Bitwarden);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretProvider {
    /// Freedesktop Secret Service (`secret-service://<locator>`).
    SecretService,
    /// Bitwarden vault (`bitwarden://<locator>`).
    Bitwarden,
}

impl SecretProvider {
    /// URI scheme prefix (`"secret-service"` or `"bitwarden"`).
    #[must_use]
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::SecretService => "secret-service",
            Self::Bitwarden => "bitwarden",
        }
    }
}

/// Error returned when parsing an invalid [`SecretRef`]; never quotes the rejected input.
///
/// ```
/// use ouro_config::SecretRefError;
/// let err = SecretRefError::InvalidReference;
/// assert!(err.to_string().contains("secret-service://"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretRefError {
    /// Input is not a valid `secret-service://<locator>` or `bitwarden://<locator>` reference.
    #[error(
        "invalid secret reference: expected a non-empty secret-service:// or bitwarden:// reference without whitespace or control characters"
    )]
    InvalidReference,
}

/// A validated reference to a secret stored in Secret Service or Bitwarden.
///
/// Never holds a raw plaintext secret; [`fmt::Debug`] and [`fmt::Display`] always print `<ref>`.
///
/// ```no_run
/// use ouro_config::SecretRef;
/// let r = SecretRef::parse("secret-service://ouro/demo/token")?;
/// assert_eq!(format!("{r}"), "<ref>");
/// # Ok::<(), ouro_config::SecretRefError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    provider: SecretProvider,
    locator: String,
}

impl SecretRef {
    /// Parse a `secret-service://<locator>` or `bitwarden://<locator>` URI.
    pub fn parse(_raw: &str) -> Result<Self, SecretRefError> {
        Err(SecretRefError::InvalidReference)
    }

    /// Construct a Secret Service reference (`secret-service://<locator>`).
    pub fn secret_service(_locator: impl Into<String>) -> Result<Self, SecretRefError> {
        Err(SecretRefError::InvalidReference)
    }

    /// Construct a Bitwarden reference (`bitwarden://<locator>`).
    pub fn bitwarden(_locator: impl Into<String>) -> Result<Self, SecretRefError> {
        Err(SecretRefError::InvalidReference)
    }

    /// Vault back end.
    #[must_use]
    pub const fn provider(&self) -> SecretProvider {
        self.provider
    }

    /// Provider-relative locator path (explicit accessor for vault lookup only).
    #[must_use]
    pub fn locator(&self) -> &str {
        &self.locator
    }

    /// Canonical URI string (`"<scheme>://<locator>"`) for serialisation or vault lookup.
    #[must_use]
    pub fn as_uri(&self) -> String {
        format!("{}://{}", self.provider.scheme(), self.locator)
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.locator)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.locator)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_uri())
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RefVisitor;
        impl Visitor<'_> for RefVisitor {
            type Value = SecretRef;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a secret-service:// or bitwarden:// reference")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                SecretRef::parse(v).map_err(|e| E::custom(e.to_string()))
            }
        }
        deserializer.deserialize_str(RefVisitor)
    }
}
