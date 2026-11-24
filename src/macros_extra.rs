//! Additional declaration macros: [`section_type!`](crate::section_type),
//! [`registry!`](crate::registry) and [`app_name!`](crate::app_name).

/// Declare a nested typed configuration struct used as a field type inside [`section!`](crate::section).
///
/// Supports both semicolon-separated (`SurfaceRender { look: Option<String> = None; }`) and
/// comma-separated (`LayerSpec { width: u32 = 420, height: u32 = 640 }`) field declarations.
/// Emits `Debug`, `Clone`, `PartialEq`, `Default`, and serde `Serialize` / `Deserialize`
/// wired to `ouro_config::__private::serde` so callers need no direct `serde` dependency.
///
/// ```
/// ouro_config::section_type! {
///     /// Demo nested struct.
///     pub struct DemoSub {
///         /// Width in pixels.
///         width: u32 = 420;
///     }
/// }
/// assert_eq!(DemoSub::default().width, 420);
/// ```
#[macro_export]
macro_rules! section_type {
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident {
            $(
                $(#[doc = $fdoc:literal])*
                $field:ident : $fty:ty = $default:expr
            );* $(;)?
        }
    ) => {
        $crate::__section_type_emit! {
            $(#[doc = $sdoc])*
            $vis struct $name {
                $( [ $($fdoc)* ] $field : $fty = $default, )*
            }
        }
    };
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident {
            $(
                $(#[doc = $fdoc:literal])*
                $field:ident : $fty:ty = $default:expr
            ),* $(,)?
        }
    ) => {
        $crate::__section_type_emit! {
            $(#[doc = $sdoc])*
            $vis struct $name {
                $( [ $($fdoc)* ] $field : $fty = $default, )*
            }
        }
    };
}

/// Emit struct and `Default` impl for [`section_type!`] (internal).
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_emit {
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident {
            $( [ $($fdoc:literal)* ] $field:ident : $fty:ty = $default:expr, )*
        }
    ) => {
        $(#[doc = $sdoc])*
        #[derive(
            ::core::clone::Clone,
            ::core::cmp::PartialEq,
            $crate::__private::serde::Serialize,
            $crate::__private::serde::Deserialize,
        )]
        #[serde(crate = "ouro_config::__private::serde", default)]
        $vis struct $name {
            $(
                #[doc = $crate::__field_doc!($field; $($fdoc)*)]
                pub $field: $fty,
            )*
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                let mut debug = f.debug_struct(::core::stringify!($name));
                $(
                    if $crate::__type_may_contain_secret!($fty) {
                        debug.field(::core::stringify!($field), &$crate::__private::REDACTED);
                    } else {
                        debug.field(::core::stringify!($field), &self.$field);
                    }
                )*
                debug.finish()
            }
        }

        impl ::core::default::Default for $name {
            fn default() -> Self {
                Self {
                    $( $field: $default, )*
                }
            }
        }

        impl $crate::__private::SecretSafety for $name {
            fn may_contain_secret() -> bool {
                false $( || $crate::__type_may_contain_secret!($fty) )*
            }
        }
    };
}

/// Provide a fallback doc string when a [`section_type!`] field omits doc comments (internal).
#[doc(hidden)]
#[macro_export]
macro_rules! __field_doc {
    ($field:ident;) => {
        ::core::concat!("Configuration field `", ::core::stringify!($field), "`.")
    };
    ($field:ident; $($fdoc:literal)+) => {
        ::core::concat!($($fdoc, "\n",)+)
    };
}

/// Declare a static [`Registry`](crate::Registry) checked at compile time for valid,
/// non-overlapping namespaces (built-in `layers` and `config` are always included first).
///
/// ```
/// ouro_config::section! {
///     /// Demo section.
///     pub struct DemoRegSec in "demoreg" (version = 1) {
///         /// Flag.
///         on: bool = true, reload = hot;
///     }
/// }
/// ouro_config::registry!(pub static DEMO_REG = [DemoRegSec]);
/// assert_eq!(
///     DEMO_REG.namespaces().collect::<Vec<_>>(),
///     ["layers", "config", "demoreg"]
/// );
/// ```
///
/// Duplicate namespaces fail to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// First.
///     pub struct DupA in "dup" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::section! {
///     /// Second.
///     pub struct DupB in "dup" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::registry!(pub static DUP_REG = [DupA, DupB]);
/// ```
///
/// Overlapping dotted namespaces fail to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Parent.
///     pub struct ParentNs in "parent" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::section! {
///     /// Child.
///     pub struct ChildNs in "parent.child" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::registry!(pub static OVERLAP_REG = [ParentNs, ChildNs]);
/// ```
///
/// Colliding with a built-in namespace (`layers` or `config`) fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Collides with built-in `config`.
///     pub struct BadBuiltin in "config" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::registry!(pub static BUILTIN_COLLIDE = [BadBuiltin]);
/// ```
///
/// Invalid namespace syntax fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Invalid uppercase namespace.
///     pub struct BadCase in "Bad" (version = 1) {
///         /// Value.
///         v: u8 = 1, reload = hot;
///     }
/// }
/// ouro_config::registry!(pub static INVALID_REG = [BadCase]);
/// ```
#[macro_export]
macro_rules! registry {
    (
        #[doc = $doc0:literal]
        $(#[doc = $doc:literal])*
        $vis:vis static $name:ident = [ $($sec:ty),* $(,)? ] $(;)?
    ) => {
        #[doc = $doc0]
        $(#[doc = $doc])*
        $vis static $name: $crate::Registry = const {
            const SECTIONS: &[$crate::__private::SectionInfo] = &[
                $crate::__private::SectionInfo::of::<$crate::LayersConfig>(),
                $crate::__private::SectionInfo::of::<$crate::ConfigSection>(),
                $( $crate::__private::SectionInfo::of::<$sec>(), )*
            ];
            $crate::__private::validate_registry_namespaces(SECTIONS);
            $crate::Registry::__from_static(SECTIONS)
        };
    };
    (
        $vis:vis static $name:ident = [ $($sec:ty),* $(,)? ] $(;)?
    ) => {
        $crate::registry! {
            /// Static configuration registry generated by [`ouro_config::registry!`].
            $vis static $name = [ $($sec),* ]
        }
    };
}

/// A compile-time checked [`AppName`](crate::AppName): an invalid literal fails the build.
///
/// ```
/// const APP: ouro_config::AppName = ouro_config::app_name!("privileged");
/// assert_eq!(APP.as_str(), "privileged");
/// ```
///
/// ```compile_fail
/// const APP: ouro_config::AppName = ouro_config::app_name!("Not/Valid");
/// ```
///
/// The reserved names `system` and `hosts` fail too:
///
/// ```compile_fail
/// const APP: ouro_config::AppName = ouro_config::app_name!("system");
/// ```
#[macro_export]
macro_rules! app_name {
    ($name:literal) => {
        const {
            ::core::assert!(
                $crate::AppName::is_valid($name),
                "invalid Ouro app name (expected [a-z][a-z0-9_-], at most 32 bytes, not system or hosts)"
            );
            $crate::AppName::__checked($name)
        }
    };
}
