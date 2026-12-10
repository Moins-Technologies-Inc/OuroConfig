//! Declaration macros: [`section!`](crate::section) (R6), [`section_type!`](crate::section_type),
//! [`registry!`](crate::registry) and [`app_name!`](crate::app_name).

/// Declare a typed configuration section: the only place its keys, defaults, docs, ranges and
/// reload policies exist (ruling R6).
///
/// Each field reads `name: Type = default_expr[, range = PATTERN][, check = path], reload =
/// hot|restart[, ui = toggle|choice|slider|slider(step = N)|text|group][, advanced];`. `range` is
/// a pattern (`0 | 30..=480`); `check` is a `fn(&Type) -> Result<(), FieldErrorKind>`. The macro
/// emits the struct (private fields, one getter per field), `Default`, serde `Serialize` and
/// `Deserialize` (missing keys take their default; unknown keys are ignored here and reported
/// by the store), and `impl Section`. Field types need `Debug`, `Clone`, `PartialEq` and serde
/// support; callers need no direct serde dependency.
///
/// Compile-time invariants enforced on every section: `version >= 1`, non-empty doc comment and
/// default on every field, `step > 0` for `slider(step = N)`, and no field named `version`.
///
/// ```
/// use ouro_config::{Section, UiHint};
/// ouro_config::section! {
///     /// Demo settings.
///     pub struct DemoConfig in "demo" (version = 1) {
///         /// Frame-rate cap; 0 = display rate.
///         max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
///         /// Enable the demo.
///         enabled: bool = true, reload = restart;
///     }
/// }
/// let config = DemoConfig::default();
/// assert_eq!(*config.max_fps(), 0);
/// assert_eq!(DemoConfig::keys()[0].range, Some("0 | 30..=480"));
/// assert_eq!(DemoConfig::keys()[0].ui, Some(UiHint::Slider { step: Some(10) }));
/// assert!(DemoConfig::keys()[0].advanced);
/// assert!(!DemoConfig::keys()[0].sensitive);
/// ```
///
/// `version = 0` fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Invalid version.
///     pub struct BadVer in "bad_ver" (version = 0) {
///         /// A key.
///         flag: bool = false, reload = hot;
///     }
/// }
/// ```
///
/// `slider(step = 0)` fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Invalid slider step.
///     pub struct BadStep in "bad_step" (version = 1) {
///         /// A key.
///         n: u16 = 10, reload = hot, ui = slider(step = 0);
///     }
/// }
/// ```
///
/// A field without a doc comment fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Missing field doc.
///     pub struct NoDoc in "no_doc" (version = 1) {
///         flag: bool = false, reload = hot;
///     }
/// }
/// ```
///
/// A whitespace-only field doc comment fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Blank field doc.
///     pub struct BlankDoc in "blank_doc" (version = 1) {
///         ///
///         flag: bool = false, reload = hot;
///     }
/// }
/// ```
///
/// A field literally named `version` fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Reserved field name.
///     pub struct ReservedField in "reserved" (version = 1) {
///         /// Collides with the section schema version key.
///         version: u32 = 1, reload = restart;
///     }
/// }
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
                    $(, $tail_k:ident $(= $tail_v:ident $( ( step = $step:expr ) )? )? )*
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
                const KEYS: &[$crate::KeyMeta] = {
                    const ITEMS: &[$crate::KeyMeta] = &[
                        $(
                            $crate::KeyMeta {
                                name: ::core::stringify!($field),
                                doc: ::core::concat!($($fdoc, "\n",)*),
                                type_name: ::core::stringify!($fty),
                                default: ::core::stringify!($default),
                                range: $crate::__opt_str!($(::core::stringify!($range))?),
                                reload: $crate::__reload!($reload),
                                ui: $crate::__field_tail!($($tail_k $(= $tail_v $( ( step = $step ) )? )?),*).0,
                                advanced: $crate::__field_tail!($($tail_k $(= $tail_v $( ( step = $step ) )? )?),*).1,
                                sensitive: false,
                            },
                        )*
                    ];
                    $crate::__private::check_section_invariants($ver, ITEMS);
                    ITEMS
                };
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

/// Declare a nested typed configuration struct for use inside [`section!`] or [`crate::EnumMap`].
///
/// Emits private fields with getters, `Default`, serde `Serialize`/`Deserialize` (via
/// `ouro_config::__private::serde`, so callers need no direct serde dependency), and
/// `validate(prefix, errors)` for any declared `range` or `check` rules.
///
/// ```
/// ouro_config::section_type! {
///     /// Per-surface render overrides.
///     pub struct SurfaceRender {
///         look: Option<String> = None;
///         /// Blur radius.
///         blur: u8 = 10, range = 0..=100;
///     }
/// }
/// let s = SurfaceRender::default();
/// assert_eq!(s.look(), &None);
/// assert_eq!(*s.blur(), 10);
/// ```
#[macro_export]
macro_rules! section_type {
    (
        $(#[doc = $sdoc:literal])*
        $vis:vis struct $name:ident {
            $($body:tt)*
        }
    ) => {
        $crate::__section_type_parse!(
            header: [ $(#[doc = $sdoc])* $vis struct $name ],
            fields: [],
            rest: [ $($body)* ]
        );
    };
}

/// Internal TT-muncher for [`section_type!`]: splits fields on `;` so `range = <pat>` can sit at
/// the end of a field without violating `macro_rules!` follow-set rules.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_parse {
    (
        header: [ $(#[doc = $sdoc:literal])* $vis:vis struct $name:ident ],
        fields: [ $( { docs: [$($fdoc:literal),*], name: $field:ident, ty: $fty:ty, default: $default:expr, mods: [$($mods:tt)*] } )* ],
        rest: []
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
                $crate::__section_type_getter!($field : $fty ; $($fdoc),*);
            )*

            /// Validate every declared `range` and `check` rule on this struct, reporting
            /// failures under `prefix`.
            pub fn validate(
                &self,
                prefix: &str,
                errors: &mut ::std::vec::Vec<$crate::FieldError>,
            ) {
                let _ = (prefix, &errors);
                $(
                    $crate::__section_type_validate!(self.$field, prefix, ::core::stringify!($field), errors ; $($mods)*);
                )*
            }
        }
    };
    // Field with `range = <pat>, check = <path>;`
    (
        header: $header:tt,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , range = $range:pat , check = $check:path ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, mods: [range = $range , check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Field with `range = <pat>;` — match up to `;` by collecting tokens until `;`
    (
        header: $header:tt,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , range = $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_collect_range!(
            header: $header,
            fields: [ $($parsed)* ],
            docs: [$($fdoc),*],
            name: $field,
            ty: $fty,
            default: $default,
            acc: [],
            rest: [ $($tail)* ]
        );
    };
    // Field with `check = <path>;`
    (
        header: $header:tt,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , check = $check:path ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, mods: [check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Plain field without `range` or `check`
    (
        header: $header:tt,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, mods: [] } ],
            rest: [ $($tail)* ]
        );
    };
}

/// Collect `range = <pat>` tokens up to `;` and terminate with `,` for `$range:pat`.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_collect_range {
    (
        header: $header:tt,
        fields: [ $($parsed:tt)* ],
        docs: $docs:tt,
        name: $field:ident,
        ty: $fty:ty,
        default: $default:expr,
        acc: [ $($acc:tt)+ ],
        rest: [ ; $($tail:tt)* ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            fields: [ $($parsed)* { docs: $docs, name: $field, ty: $fty, default: $default, mods: [range = $($acc)+ ,] } ],
            rest: [ $($tail)* ]
        );
    };
    (
        header: $header:tt,
        fields: $parsed:tt,
        docs: $docs:tt,
        name: $field:ident,
        ty: $fty:ty,
        default: $default:expr,
        acc: [ $($acc:tt)* ],
        rest: [ $tok:tt $($tail:tt)* ]
    ) => {
        $crate::__section_type_collect_range!(
            header: $header,
            fields: $parsed,
            docs: $docs,
            name: $field,
            ty: $fty,
            default: $default,
            acc: [ $($acc)* $tok ],
            rest: [ $($tail)* ]
        );
    };
}

/// Emit validation checks for one field of [`section_type!`].
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_validate {
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr ;) => {};
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr ; range = $range:pat ,) => {
        if !::core::matches!($val, $range) {
            $errors.push($crate::FieldError::new(
                $prefix,
                $fname,
                $crate::FieldErrorKind::OutOfRange {
                    got: ::std::format!("{:?}", $val),
                    expected: ::core::stringify!($range),
                },
            ));
        }
    };
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr ; check = $check:path ,) => {
        if let ::core::result::Result::Err(kind) = $check(&$val) {
            $errors.push($crate::FieldError::new($prefix, $fname, kind));
        }
    };
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr ; range = $range:pat , check = $check:path ,) => {
        $crate::__section_type_validate!($val, $prefix, $fname, $errors ; range = $range ,);
        $crate::__section_type_validate!($val, $prefix, $fname, $errors ; check = $check ,);
    };
}

/// Declare a static [`Registry`](crate::Registry) with compile-time namespace validation.
///
/// The built-in namespaces `layers` and `config` are included automatically. Duplicate,
/// overlapping (e.g. `a` and `a.b`), built-in-colliding, or syntactically invalid namespaces
/// fail to compile.
///
/// ```
/// ouro_config::section! {
///     /// Demo section.
///     pub struct DemoA in "demo_a" (version = 1) {
///         /// Enabled flag.
///         enabled: bool = true, reload = hot;
///     }
/// }
/// ouro_config::registry!(
///     /// Application registry.
///     pub static REGISTRY = [DemoA]
/// );
/// assert_eq!(
///     REGISTRY.namespaces().collect::<Vec<_>>(),
///     ["layers", "config", "demo_a"]
/// );
/// ```
///
/// Duplicate namespaces fail to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// First.
///     pub struct First in "dup" (version = 1) {
///         /// Flag.
///         a: bool = false, reload = hot;
///     }
/// }
/// ouro_config::section! {
///     /// Second.
///     pub struct Second in "dup" (version = 1) {
///         /// Flag.
///         b: bool = false, reload = hot;
///     }
/// }
/// ouro_config::registry!(static BAD = [First, Second]);
/// ```
///
/// Overlapping dotted namespaces (`"a"` and `"a.b"`) fail to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Parent.
///     pub struct Parent in "parent" (version = 1) {
///         /// Flag.
///         a: bool = false, reload = hot;
///     }
/// }
/// ouro_config::section! {
///     /// Child.
///     pub struct Child in "parent.child" (version = 1) {
///         /// Flag.
///         b: bool = false, reload = hot;
///     }
/// }
/// ouro_config::registry!(static BAD = [Parent, Child]);
/// ```
///
/// Colliding with a built-in namespace (`"config"` or `"layers"`) fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Collides with built-in `config`.
///     pub struct Clash in "config.sub" (version = 1) {
///         /// Flag.
///         a: bool = false, reload = hot;
///     }
/// }
/// ouro_config::registry!(static BAD = [Clash]);
/// ```
///
/// Invalid namespace syntax fails to compile:
///
/// ```compile_fail
/// ouro_config::section! {
///     /// Uppercase is invalid.
///     pub struct BadNs in "Bad" (version = 1) {
///         /// Flag.
///         a: bool = false, reload = hot;
///     }
/// }
/// ouro_config::registry!(static BAD = [BadNs]);
/// ```
#[macro_export]
macro_rules! registry {
    (
        $(#[doc = $doc:literal])*
        $vis:vis static $name:ident = [$($section:ty),* $(,)?] $(;)?
    ) => {
        const _: () = {
            const NAMESPACES: &[&str] = &[
                <$crate::LayersConfig as $crate::Section>::NAMESPACE,
                <$crate::ConfigSection as $crate::Section>::NAMESPACE,
                $(<$section as $crate::Section>::NAMESPACE,)*
            ];
            $crate::__private::check_registry_namespaces(NAMESPACES);
        };

        $(#[doc = $doc])*
        $vis static $name: ::std::sync::LazyLock<$crate::Registry> =
            ::std::sync::LazyLock::new(|| {
                $crate::Registry::__from_validated_sections(::std::vec![
                    $crate::__private::section_info::<$crate::LayersConfig>(),
                    $crate::__private::section_info::<$crate::ConfigSection>(),
                    $($crate::__private::section_info::<$section>(),)*
                ])
            });
    };
}

/// Getter for [`section_type!`] that supplies a fallback doc comment when none was written.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_getter {
    ($field:ident : $fty:ty ; ) => {
        #[doc = ::core::concat!("Value of `", ::core::stringify!($field), "`.")]
        #[must_use]
        pub fn $field(&self) -> &$fty {
            &self.$field
        }
    };
    ($field:ident : $fty:ty ; $($fdoc:literal),+ ) => {
        $(#[doc = $fdoc])+
        #[must_use]
        pub fn $field(&self) -> &$fty {
            &self.$field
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
    (slider(step = $step:expr)) => {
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

/// Parse optional `, ui = ...` and `, advanced` modifiers (internal to [`section!`]).
#[doc(hidden)]
#[macro_export]
macro_rules! __field_tail {
    () => {
        (::core::option::Option::<$crate::UiHint>::None, false)
    };
    (advanced) => {
        (::core::option::Option::<$crate::UiHint>::None, true)
    };
    (ui = $ui:ident) => {
        ($crate::__ui!($ui), false)
    };
    (ui = $ui:ident ( step = $step:expr )) => {
        ($crate::__ui!($ui(step = $step)), false)
    };
    (ui = $ui:ident, advanced) => {
        ($crate::__ui!($ui), true)
    };
    (ui = $ui:ident ( step = $step:expr ), advanced) => {
        ($crate::__ui!($ui(step = $step)), true)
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
