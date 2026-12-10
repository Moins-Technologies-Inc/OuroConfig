//! [`DevBacktrace`]: backtraces in dev builds only.

use std::fmt;

/// Backtrace captured in dev builds (`debug_assertions`) or with feature `error-trace`.
///
/// Zero-sized otherwise, so the PAM module and the root helper pay nothing. `ouro-config` sits
/// below `ouro-runtime` and cannot use its `error::Trace` (INTERFACES.md, error discipline).
///
/// ```
/// let bt = ouro_config::DevBacktrace::capture();
/// let _ = format!("{bt:?}");
/// ```
pub struct DevBacktrace {
    #[cfg(any(debug_assertions, feature = "error-trace"))]
    inner: Box<std::backtrace::Backtrace>,
}

impl DevBacktrace {
    /// Capture a backtrace when enabled, or return the zero-sized marker.
    ///
    /// # Examples
    ///
    /// ```
    /// let bt = ouro_config::DevBacktrace::capture();
    /// assert!(!format!("{bt:?}").is_empty());
    /// ```
    #[must_use]
    pub fn capture() -> Self {
        Self {
            #[cfg(any(debug_assertions, feature = "error-trace"))]
            inner: Box::new(std::backtrace::Backtrace::force_capture()),
        }
    }
}

impl fmt::Debug for DevBacktrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(any(debug_assertions, feature = "error-trace"))]
        {
            write!(f, "{}", self.inner)
        }
        #[cfg(not(any(debug_assertions, feature = "error-trace")))]
        {
            f.write_str("<disabled>")
        }
    }
}
