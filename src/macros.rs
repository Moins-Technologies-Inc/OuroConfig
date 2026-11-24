//! Declaration macros: [`section!`](crate::section) (R6), [`section_type!`](crate::section_type),
//! [`registry!`](crate::registry) and [`app_name!`](crate::app_name).

/// Declare a typed configuration section: the only place its keys, defaults, docs, ranges,
/// reload policies, UI hints and migrations exist (ruling R6).
///
/// Each field reads:
/// `name: Type = default_expr[, range = PATTERN][, check = path], reload = hot|restart[, ui = toggle|choice|slider|slider(step = N)|text|group][, advanced][, sensitive];`
/// (`advanced` and `sensitive` may appear in either order). An optional `migrations { ... }`
/// block after the struct body declares schema migrations (`rename`, `move`, `remove`, `map` /
/// `map_value`).
///
/// ```
/// use ouro_config::{Section, UiHint};
/// ouro_config::section! {
///     /// Demo settings.
///     pub struct DemoConfig in "demo" (version = 2) {
///         /// Frame-rate cap; 0 = display rate.
///         max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
///         /// Enable the demo.
///         enabled: bool = true, reload = restart;
///     }
///     migrations {
///         1 => 2: rename("fps", "max_fps");
///     }
/// }
/// let config = DemoConfig::default();
/// assert_eq!(*config.max_fps(), 0);
/// assert_eq!(DemoConfig::keys()[0].ui, Some(UiHint::Slider { step: Some(10) }));
/// assert!(DemoConfig::keys()[0].advanced);
/// assert_eq!(DemoConfig::migrations().len(), 1);
/// ```
///
/// Every key must have a non-empty doc comment (`KeyMeta` invariant):
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Missing field doc.
///     pub struct UndocKey in "undoc" (version = 1) {
///         value: u8 = 1, reload = hot;
///     }
/// }
/// ```
///
/// A whitespace-only doc comment is also refused:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Blank field doc.
///     pub struct BlankDoc in "blank" (version = 1) {
///         ///
///         value: u8 = 1, reload = hot;
///     }
/// }
/// ```
///
/// A zero slider step is refused at compile time:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Zero step.
///     pub struct ZeroStep in "zstep" (version = 1) {
///         /// Slider with zero step.
///         value: u8 = 1, reload = hot, ui = slider(step = 0);
///     }
/// }
/// ```
///
/// Version 0 is refused at compile time:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Zero version.
///     pub struct ZeroVer in "zver" (version = 0) {
///         /// Value.
///         value: u8 = 1, reload = hot;
///     }
/// }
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
            type FileView = $crate::__private::NamespaceFileView<Self>;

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
                            ui: $crate::__ui!($($ui)*),
                            advanced: $adv,
                            sensitive: $sens,
                        },
                    )*
                ];
                const {
                    $crate::__private::assert_key_meta_invariants($ver, KEYS);
                }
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
                const MIGRATIONS: &[$crate::Migration] = $crate::__migrations!($($mig)*);
                MIGRATIONS
            }
        }

        const _: () = {
            const KEYS: &[$crate::KeyMeta] = &[
                $(
                    $crate::KeyMeta {
                        name: ::core::stringify!($field),
                        doc: ::core::concat!($($fdoc, "\n",)*),
                        type_name: ::core::stringify!($fty),
                        default: ::core::stringify!($default),
                        range: $crate::__opt_str!($(::core::stringify!($range))?),
                        reload: $crate::__reload!($reload),
                        ui: $crate::__ui!($($ui)*),
                        advanced: $adv,
                        sensitive: $sens,
                    },
                )*
            ];
            $crate::__private::assert_key_meta_invariants($ver, KEYS);
        };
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
            ::core::fmt::Debug,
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

        impl ::core::default::Default for $name {
            fn default() -> Self {
                Self {
                    $( $field: $default, )*
                }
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

/// Expand a `migrations { ... }` block into a `&[Migration]` slice (internal).
#[doc(hidden)]
#[macro_export]
macro_rules! __migrations {
    () => {
        &[]
    };
    (
        $(
            $from:literal => $to:literal : $( $op:ident ( $($arg:tt)* ) ),+ $(,)? ;
        )*
    ) => {
        &[
            $(
                $crate::Migration {
                    from: $from,
                    to: $to,
                    ops: &[
                        $( $crate::__migration_op!($op ( $($arg)* )), )*
                    ],
                },
            )*
        ]
    };
}

/// Expand one migration operation inside [`section!`] (internal).
#[doc(hidden)]
#[macro_export]
macro_rules! __migration_op {
    (rename($from:literal, $to:literal)) => {
        $crate::MigrationOp::Rename {
            from: $from,
            to: $to,
        }
    };
    (move($from:literal, $to_namespace:literal, $to:literal)) => {
        $crate::MigrationOp::Move {
            from: $from,
            to_namespace: $to_namespace,
            to: $to,
        }
    };
    (remove($key:literal)) => {
        $crate::MigrationOp::Remove { key: $key }
    };
    (map($key:literal, $map:path)) => {
        $crate::MigrationOp::MapValue {
            key: $key,
            map: $map,
        }
    };
    (map_value($key:literal, $map:path)) => {
        $crate::MigrationOp::MapValue {
            key: $key,
            map: $map,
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
        ::core::option::Option::Some($crate::UiHint::Slider {
            step: ::core::option::Option::None,
        })
    };
    (slider($step:expr)) => {
        ::core::option::Option::Some($crate::UiHint::Slider {
            step: ::core::option::Option::Some($step),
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
