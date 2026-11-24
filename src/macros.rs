//! Declaration macros: [`section!`](crate::section) (R6), [`section_type!`](crate::section_type),
//! [`registry!`](crate::registry) and [`app_name!`](crate::app_name).

/// Declare a typed configuration section: the only place its keys, defaults, docs, ranges and
/// reload policies exist (ruling R6).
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
            $($body:tt)*
        }
        $(migrations { $($mig:tt)* })?
    ) => {
        $crate::__section_parse! {
            @header [ $(#[doc = $sdoc])* | $vis struct $name | $ns | $ver | [ $($($mig)*)? ] ]
            @fields []
            @rem [ $($body)* ]
        }
    };
}

/// Parse fields of [`section!`] one at a time (internal).
#[doc(hidden)]
#[macro_export]
macro_rules! __section_parse {
    // All fields parsed -> emit the struct and impls (RED stub: ignores advanced/sensitive/step/migrations).
    (
        @header [ $(#[doc = $sdoc:literal])* | $vis:vis struct $name:ident | $ns:literal | $ver:literal | [ $($mig:tt)* ] ]
        @fields [ $( {
            docs: [ $($fdoc:literal)* ],
            field: $field:ident,
            ty: $fty:ty,
            default: $default:expr,
            range: [ $($range:pat)? ],
            check: [ $($check:path)? ],
            reload: $reload:ident,
            ui: [ $($ui:tt)* ],
            advanced: $adv:ident,
            sensitive: $sens:ident,
        } )* ]
        @rem []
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
                            ui: $crate::__ui_stub!($($ui)*),
                            advanced: false,
                            sensitive: false,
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

            fn migrations() -> &'static [$crate::Migration] {
                let _ = ($($adv, $sens,)*);
                $crate::__mig_stub!($($mig)*);
                &[]
            }
        }
    };

    // Start parsing one field: docs + ident : ty = default, then attributes up to `;`.
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @rem [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr
            $(, range = $range:pat)?
            $(, check = $check:path)?
            , reload = $reload:ident
            $($rest:tt)*
        ]
    ) => {
        $crate::__section_tail! {
            @header $hdr
            @fields [ $($acc)* ]
            @cur [
                docs: [ $($fdoc)* ],
                field: $field,
                ty: $fty,
                default: $default,
                range: [ $($range)? ],
                check: [ $($check)? ],
                reload: $reload,
                ui: [],
                advanced: false,
                sensitive: false,
            ]
            @rem [ $($rest)* ]
        }
    };
}

/// Parse optional trailing attributes (`ui`, `advanced`, `sensitive`) of one field up to `;`.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_tail {
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @cur [ $($cur:tt)* ]
        @rem [ ; $($rest:tt)* ]
    ) => {
        $crate::__section_parse! {
            @header $hdr
            @fields [ $($acc)* { $($cur)* } ]
            @rem [ $($rest)* ]
        }
    };
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @cur [
            docs: $docs:tt,
            field: $field:ident,
            ty: $fty:ty,
            default: $default:expr,
            range: $range:tt,
            check: $check:tt,
            reload: $reload:ident,
            ui: [],
            advanced: $adv:ident,
            sensitive: $sens:ident,
        ]
        @rem [ , ui = slider(step = $step:expr) $($rest:tt)* ]
    ) => {
        $crate::__section_tail! {
            @header $hdr
            @fields [ $($acc)* ]
            @cur [
                docs: $docs,
                field: $field,
                ty: $fty,
                default: $default,
                range: $range,
                check: $check,
                reload: $reload,
                ui: [ slider($step) ],
                advanced: $adv,
                sensitive: $sens,
            ]
            @rem [ $($rest)* ]
        }
    };
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @cur [
            docs: $docs:tt,
            field: $field:ident,
            ty: $fty:ty,
            default: $default:expr,
            range: $range:tt,
            check: $check:tt,
            reload: $reload:ident,
            ui: [],
            advanced: $adv:ident,
            sensitive: $sens:ident,
        ]
        @rem [ , ui = $ui:ident $($rest:tt)* ]
    ) => {
        $crate::__section_tail! {
            @header $hdr
            @fields [ $($acc)* ]
            @cur [
                docs: $docs,
                field: $field,
                ty: $fty,
                default: $default,
                range: $range,
                check: $check,
                reload: $reload,
                ui: [ $ui ],
                advanced: $adv,
                sensitive: $sens,
            ]
            @rem [ $($rest)* ]
        }
    };
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @cur [
            docs: $docs:tt,
            field: $field:ident,
            ty: $fty:ty,
            default: $default:expr,
            range: $range:tt,
            check: $check:tt,
            reload: $reload:ident,
            ui: $ui:tt,
            advanced: false,
            sensitive: $sens:ident,
        ]
        @rem [ , advanced $($rest:tt)* ]
    ) => {
        $crate::__section_tail! {
            @header $hdr
            @fields [ $($acc)* ]
            @cur [
                docs: $docs,
                field: $field,
                ty: $fty,
                default: $default,
                range: $range,
                check: $check,
                reload: $reload,
                ui: $ui,
                advanced: true,
                sensitive: $sens,
            ]
            @rem [ $($rest)* ]
        }
    };
    (
        @header $hdr:tt
        @fields [ $($acc:tt)* ]
        @cur [
            docs: $docs:tt,
            field: $field:ident,
            ty: $fty:ty,
            default: $default:expr,
            range: $range:tt,
            check: $check:tt,
            reload: $reload:ident,
            ui: $ui:tt,
            advanced: $adv:ident,
            sensitive: false,
        ]
        @rem [ , sensitive $($rest:tt)* ]
    ) => {
        $crate::__section_tail! {
            @header $hdr
            @fields [ $($acc)* ]
            @cur [
                docs: $docs,
                field: $field,
                ty: $fty,
                default: $default,
                range: $range,
                check: $check,
                reload: $reload,
                ui: $ui,
                advanced: $adv,
                sensitive: true,
            ]
            @rem [ $($rest)* ]
        }
    };
}

/// Declare a nested typed configuration struct used as a field type inside [`section!`].
///
/// ```
/// ouro_config::section_type! {
///     /// Demo nested struct.
///     pub struct DemoSub {
///         /// Width in pixels.
///         width: u32 = 0;
///     }
/// }
/// assert_eq!(DemoSub::default().width, 0);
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
        $(#[doc = $sdoc])*
        #[derive(
            ::core::fmt::Debug,
            ::core::clone::Clone,
            ::core::cmp::PartialEq,
            ::core::default::Default,
            $crate::__private::serde::Serialize,
            $crate::__private::serde::Deserialize,
        )]
        #[serde(crate = "ouro_config::__private::serde", default)]
        $vis struct $name {
            $(
                #[allow(missing_docs)]
                $(#[doc = $fdoc])*
                pub $field: $fty,
            )*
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
        $(#[doc = $sdoc])*
        #[derive(
            ::core::fmt::Debug,
            ::core::clone::Clone,
            ::core::cmp::PartialEq,
            ::core::default::Default,
            $crate::__private::serde::Serialize,
            $crate::__private::serde::Deserialize,
        )]
        #[serde(crate = "ouro_config::__private::serde", default)]
        $vis struct $name {
            $(
                #[allow(missing_docs)]
                $(#[doc = $fdoc])*
                pub $field: $fty,
            )*
        }
    };
}

/// Declare a static [`Registry`](crate::Registry) checked at compile time for valid,
/// non-overlapping namespaces.
///
/// ```
/// ouro_config::registry!(pub static DEMO_REG = []);
/// assert_eq!(DEMO_REG.namespaces().collect::<Vec<_>>(), ["layers", "config"]);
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
        $vis static $name: $crate::Registry = {
            const SECTIONS: &[$crate::__private::SectionInfo] = &[
                $crate::__private::SectionInfo::of::<$crate::LayersConfig>(),
                $crate::__private::SectionInfo::of::<$crate::ConfigSection>(),
            ];
            let _ = ($(::core::marker::PhantomData::<$sec>,)*);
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

/// Stub migration parser (RED only).
#[doc(hidden)]
#[macro_export]
macro_rules! __mig_stub {
    () => {};
    (
        $(
            $from:literal => $to:literal : $( $op:ident ( $($arg:tt)* ) ),+ $(,)? ;
        )*
    ) => {
        $(
            let _ = ($from, $to);
            $( $crate::__mig_op_stub!($op ( $($arg)* )); )*
        )*
    };
}

/// Stub migration op consumer (RED only).
#[doc(hidden)]
#[macro_export]
macro_rules! __mig_op_stub {
    (rename($from:literal, $to:literal)) => {
        let _ = ($from, $to);
    };
    (move($from:literal, $ns:literal, $to:literal)) => {
        let _ = ($from, $ns, $to);
    };
    (remove($key:literal)) => {
        let _ = $key;
    };
    (map($key:literal, $f:path)) => {
        let _ = (
            $key,
            $f as fn(
                &mut $crate::__private::toml_edit::Item,
            ) -> ::core::result::Result<(), $crate::MigrationError>,
        );
    };
    (map_value($key:literal, $f:path)) => {
        let _ = (
            $key,
            $f as fn(
                &mut $crate::__private::toml_edit::Item,
            ) -> ::core::result::Result<(), $crate::MigrationError>,
        );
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

/// Stub UI hint keyword (RED only).
#[doc(hidden)]
#[macro_export]
macro_rules! __ui_stub {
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
        ::core::option::Option::Some($crate::UiHint::Slider {
            step: ::core::option::Option::None,
        })
    };
    (slider($step:expr)) => {
        ::core::option::Option::Some($crate::UiHint::Slider {
            step: ::core::option::Option::None,
        })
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
