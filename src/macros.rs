//! Declaration macros: [`section!`](crate::section!) (R6) and [`app_name!`](crate::app_name).

/// Declare a typed configuration section: the only place its keys, defaults, docs, ranges and
/// reload policies exist (ruling R6).
///
/// Each field reads `name: Type = default_expr[, range = PATTERN][, check = path], reload =
/// hot|restart[, ui = toggle|choice|slider|text|group];`. `range` is a pattern
/// (`0 | 30..=480`); `check` is a `fn(&Type) -> Result<(), FieldErrorKind>`. The macro emits
/// the struct (private fields, one getter per field), `Default`, serde `Serialize` and
/// `Deserialize` (missing keys take their default; unknown keys are ignored here and reported
/// by the store), and `impl Section`. Field types need `Debug`, `Clone`, `PartialEq` and serde
/// support; callers need no direct serde dependency.
///
/// ```
/// use ouro_config::Section;
/// ouro_config::section! {
///     /// Demo settings.
///     pub struct DemoConfig in "demo" (version = 1) {
///         /// Frame-rate cap; 0 = display rate.
///         max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider;
///         /// Enable the demo.
///         enabled: bool = true, reload = restart;
///     }
/// }
/// let config = DemoConfig::default();
/// assert_eq!(*config.max_fps(), 0);
/// assert_eq!(DemoConfig::keys()[0].range, Some("0 | 30..=480"));
/// ```
#[macro_export]
macro_rules! section {
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident in $ns:literal (version = $ver:literal) {
            $(
                $(#[doc = $fdoc:literal])*
                $field:ident : $fty:ty = $default:expr
                    $(, range = $range:pat)?
                    $(, check = $check:path)?
                    , reload = $reload:ident
                    $(, ui = $ui:ident)?
                ;
            )*
        }
    ) => {
        $(#[doc = $sdoc])*
        #[derive(
            ::core::fmt::Debug,
            ::core::clone::Clone,
            ::core::cmp::PartialEq,
            $crate::__private::serde::Serialize,
            $crate::__private::serde::Deserialize,
        )]
        #[serde(crate = "ouro_config::__private::serde", default)]
        $vis struct $name {
            $( $(#[doc = $fdoc])* $field: $fty, )*
        }

        impl ::core::default::Default for $name {
            fn default() -> Self {
                Self { $( $field: $default, )* }
            }
        }

        impl $name {
            $(
                $(#[doc = $fdoc])*
                #[must_use]
                pub fn $field(&self) -> &$fty {
                    &self.$field
                }
            )*
        }

        impl $crate::__private::Sealed for $name {}

        impl $crate::Section for $name {
            const NAMESPACE: &'static str = $ns;
            const VERSION: u32 = $ver;

            fn keys() -> &'static [$crate::KeyMeta] {
                const KEYS: &[$crate::KeyMeta] = &[
                    $(
                        $crate::KeyMeta {
                            name: ::core::stringify!($field),
                            doc: ::core::concat!($($fdoc, "\n",)*),
                            type_name: ::core::stringify!($fty),
                            default: ::core::stringify!($default),
                            range: $crate::__opt_str!($(::core::stringify!($range))?),
                            reload: $crate::__reload!($reload),
                            ui: $crate::__ui!($($ui)?),
                        },
                    )*
                ];
                KEYS
            }

            fn validate(&self, errors: &mut ::std::vec::Vec<$crate::FieldError>) {
                let _ = &errors;
                $(
                    $(
                        if !::core::matches!(self.$field, $range) {
                            errors.push($crate::FieldError::new(
                                $ns,
                                ::core::stringify!($field),
                                $crate::FieldErrorKind::OutOfRange {
                                    got: ::std::format!("{:?}", self.$field),
                                    expected: ::core::stringify!($range),
                                },
                            ));
                        }
                    )?
                    $(
                        if let ::core::result::Result::Err(kind) = $check(&self.$field) {
                            errors.push($crate::FieldError::new($ns, ::core::stringify!($field), kind));
                        }
                    )?
                )*
            }
        }
    };
}

/// `Some(x)` or `None` (internal to [`section!`]).
#[doc(hidden)]
#[macro_export]
macro_rules! __opt_str {
    () => {
        ::core::option::Option::None
    };
    ($s:expr) => {
        ::core::option::Option::Some($s)
    };
}

/// Reload policy keyword (internal to [`section!`]).
#[doc(hidden)]
#[macro_export]
macro_rules! __reload {
    (hot) => {
        $crate::Reload::Hot
    };
    (restart) => {
        $crate::Reload::Restart
    };
}

/// UI hint keyword (internal to [`section!`]).
#[doc(hidden)]
#[macro_export]
macro_rules! __ui {
    () => {
        ::core::option::Option::None
    };
    (toggle) => {
        ::core::option::Option::Some($crate::UiHint::Toggle)
    };
    (choice) => {
        ::core::option::Option::Some($crate::UiHint::Choice)
    };
    (slider) => {
        ::core::option::Option::Some($crate::UiHint::Slider)
    };
    (text) => {
        ::core::option::Option::Some($crate::UiHint::Text)
    };
    (group) => {
        ::core::option::Option::Some($crate::UiHint::Group)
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
