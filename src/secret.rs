//! Secret references ([`SecretRef`]) and redaction marker ([`REDACTED`]) (CORE-003 acceptance 9).

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::ser::{Serialize, Serializer};

/// Replacement string used wherever a `sensitive` key's value would otherwise be formatted.
///
/// ```
/// assert_eq!(ouro_config::REDACTED, "<redacted>");
/// ```
pub const REDACTED: &str = "<redacted>";

/// Vault back end referenced by a [`SecretRef`].
///
/// ```
/// use ouro_config::SecretProvider;
/// assert_ne!(SecretProvider::SecretService, SecretProvider::Bitwarden);
/// assert_eq!(SecretProvider::SecretService.scheme(), "secret-service");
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
/// ```
/// use ouro_config::{SecretProvider, SecretRef};
/// let r = SecretRef::parse("secret-service://ouro/demo/token")?;
/// assert_eq!(r.provider(), SecretProvider::SecretService);
/// assert_eq!(format!("{r}"), "<ref>");
/// assert_eq!(format!("{r:?}"), "<ref>");
/// # Ok::<(), ouro_config::SecretRefError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    provider: SecretProvider,
    locator: String,
}

/// Whether `locator` is non-empty and free of whitespace or control characters.
fn valid_locator(locator: &str) -> bool {
    !locator.is_empty() && !locator.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl SecretRef {
    /// Parse a `secret-service://<locator>` or `bitwarden://<locator>` URI.
    ///
    /// Raw plaintext secrets and unknown schemes are rejected without echoing the input.
    pub fn parse(raw: &str) -> Result<Self, SecretRefError> {
        let (provider, locator) = if let Some(rest) = raw.strip_prefix("secret-service://") {
            (SecretProvider::SecretService, rest)
        } else if let Some(rest) = raw.strip_prefix("bitwarden://") {
            (SecretProvider::Bitwarden, rest)
        } else {
            return Err(SecretRefError::InvalidReference);
        };
        if !valid_locator(locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider,
            locator: locator.to_owned(),
        })
    }

    /// Construct a Secret Service reference (`secret-service://<locator>`).
    pub fn secret_service(locator: impl Into<String>) -> Result<Self, SecretRefError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider: SecretProvider::SecretService,
            locator,
        })
    }

    /// Construct a Bitwarden reference (`bitwarden://<locator>`).
    pub fn bitwarden(locator: impl Into<String>) -> Result<Self, SecretRefError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider: SecretProvider::Bitwarden,
            locator,
        })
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
        f.write_str("<ref>")
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ref>")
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
