//! Declaration macros: [`section!`](crate::section!) (R6), [`registry!`](crate::registry),
//! [`app_name!`](crate::app_name), and [`non_secret_type!`](crate::non_secret_type).

/// Opt plain downstream types into [`NonSecret`](crate::NonSecret) (E228).
///
/// ```
/// #[derive(Debug, Clone, PartialEq)]
/// struct PlainId(u32);
/// ouro_config::non_secret_type!(PlainId);
/// fn check<T: ouro_config::NonSecret>() {}
/// check::<PlainId>();
/// ```
#[macro_export]
macro_rules! non_secret_type {
    ($($ty:ty),+ $(,)?) => {
        $(impl $crate::NonSecret for $ty {})+
    };
}

/// Declare a typed configuration section: the only place its keys, defaults, docs, ranges,
/// reload policies, sensitivity markers, and migrations exist (ruling R6, E228).
///
/// Every field NOT marked `, sensitive` must implement [`NonSecret`](crate::NonSecret) at
/// compile time. For `, sensitive` fields, `KeyMeta.default` is unconditionally `"<redacted>"`
/// and the generated [`core::fmt::Debug`] implementation redacts those fields.
///
/// ```
/// use ouro_config::{SecretRef, Section, UiHint};
/// ouro_config::section! {
///     /// Demo settings.
///     pub struct DemoConfig in "demo" (version = 2) {
///         /// Frame-rate cap; 0 = display rate.
///         max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
///         /// Enable the demo.
///         enabled: bool = true, reload = restart;
///         /// Optional secret reference.
///         api_key: Option<SecretRef> = None, reload = restart, sensitive;
///     }
///     migrations {
///         1 => 2: rename("old_fps", "max_fps");
///     }
/// }
/// let config = DemoConfig::default();
/// assert_eq!(*config.max_fps(), 0);
/// assert_eq!(DemoConfig::keys()[0].ui, Some(UiHint::Slider { step: Some(10) }));
/// assert!(DemoConfig::keys()[2].sensitive);
/// assert_eq!(DemoConfig::keys()[2].default, "<redacted>");
/// assert_eq!(DemoConfig::migrations().len(), 1);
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
        $(
            migrations {
                $(
                    $mfrom:literal => $mto:literal : $( $mop:ident ( $($marg:expr),* $(,)? ) ),+ $(,)? ;
                )*
            }
        )?
    ) => {
        $crate::__if_schema_else! {
            [
                $(#[doc = $sdoc])*
                #[derive(
                    ::core::clone::Clone,
                    ::core::cmp::PartialEq,
                    $crate::__private::serde::Serialize,
                    $crate::__private::serde::Deserialize,
                    $crate::__private::schemars::JsonSchema,
                )]
                #[serde(crate = "ouro_config::__private::serde", default)]
                #[schemars(
                    crate = "ouro_config::__private::schemars",
                    transform = $crate::__private::SectionSchemaTransform::new(
                        $ns,
                        $ver,
                        <$name as $crate::Section>::keys,
                    )
                )]
                $vis struct $name {
                    $( $(#[doc = $fdoc])* $field: $fty, )*
                }
            ]
            [
                $(#[doc = $sdoc])*
                #[derive(
                    ::core::clone::Clone,
                    ::core::cmp::PartialEq,
                    $crate::__private::serde::Serialize,
                    $crate::__private::serde::Deserialize,
                )]
                #[serde(crate = "ouro_config::__private::serde", default)]
                $vis struct $name {
                    $( $(#[doc = $fdoc])* $field: $fty, )*
                }
            ]
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                let mut s = f.debug_struct(::core::stringify!($name));
                $(
                    if $crate::__field_tail!($($tail_k $(= $tail_v $( ( step = $step ) )? )?),*).2 {
                        s.field(::core::stringify!($field), &"<redacted>");
                    } else {
                        s.field(::core::stringify!($field), &self.$field);
                    }
                )*
                s.finish()
            }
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

        $(
            $crate::__check_non_secret_if_needed!(
                $fty ; $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
            );
        )*

        impl $crate::__private::Sealed for $name {}

        impl $crate::Section for $name {
            const NAMESPACE: &'static str = $ns;
            const VERSION: u32 = $ver;
            type FileView = $crate::__private::NamespaceFileView<$name>;

            fn keys() -> &'static [$crate::KeyMeta] {
                const KEYS: &[$crate::KeyMeta] = {
                    const ITEMS: &[$crate::KeyMeta] = &[
                        $(
                            $crate::KeyMeta {
                                name: ::core::stringify!($field),
                                doc: ::core::concat!($($fdoc, "\n",)*),
                                type_name: ::core::stringify!($fty),
                                default: if $crate::__field_tail!(
                                    $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
                                ).2 {
                                    "<redacted>"
                                } else {
                                    ::core::stringify!($default)
                                },
                                range: $crate::__opt_str!($(::core::stringify!($range))?),
                                reload: $crate::__reload!($reload),
                                ui: $crate::__field_tail!(
                                    $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
                                ).0,
                                advanced: $crate::__field_tail!(
                                    $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
                                ).1,
                                sensitive: $crate::__field_tail!(
                                    $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
                                ).2,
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
                    let is_sens = $crate::__field_tail!(
                        $($tail_k $(= $tail_v $( ( step = $step ) )? )?),*
                    ).2;
                    let _ = is_sens;
                    $(
                        if !::core::matches!(self.$field, $range) {
                            errors.push($crate::FieldError::new(
                                $ns,
                                ::core::stringify!($field),
                                $crate::FieldErrorKind::OutOfRange {
                                    expected: ::core::stringify!($range),
                                },
                            ));
                        }
                    )?
                    $(
                        if let ::core::result::Result::Err(kind) = $check(&self.$field) {
                            let err = $crate::FieldError::new($ns, ::core::stringify!($field), kind);
                            errors.push($crate::__private::redact_field_error(err, is_sens));
                        }
                    )?
                )*
            }

            fn migrations() -> &'static [$crate::Migration] {
                const MIGRATIONS: &[$crate::Migration] = &[
                    $(
                        $(
                            $crate::Migration {
                                from: $mfrom,
                                to: $mto,
                                ops: &[
                                    $( $crate::__migration_op!($mop($($marg),*)) ),+
                                ],
                            },
                        )*
                    )?
                ];
                MIGRATIONS
            }

            $crate::__if_schema! {
                fn schema(
                    generator: &mut $crate::__private::schemars::SchemaGenerator,
                ) -> $crate::__private::schemars::Schema {
                    <$name as $crate::__private::schemars::JsonSchema>::json_schema(generator)
                }
            }
        }
    };
}

/// Emit a [`MigrationOp`](crate::MigrationOp) from `section!` `migrations { ... }` syntax.
#[doc(hidden)]
#[macro_export]
macro_rules! __migration_op {
    (rename($from:expr, $to:expr)) => {
        $crate::MigrationOp::Rename {
            from: $from,
            to: $to,
        }
    };
    (move($from:expr, $to_namespace:expr, $to:expr)) => {
        $crate::MigrationOp::Move {
            from: $from,
            to_namespace: $to_namespace,
            to: $to,
        }
    };
    (remove($key:expr)) => {
        $crate::MigrationOp::Remove { key: $key }
    };
    (map($key:expr, $map:expr)) => {
        $crate::MigrationOp::MapValue {
            key: $key,
            map: $map,
        }
    };
}

/// Emit a compile-time [`NonSecret`](crate::NonSecret) bound unless `sensitive` is present.
#[doc(hidden)]
#[macro_export]
macro_rules! __check_non_secret_if_needed {
    ($fty:ty ;) => {
        const _: () = {
            $crate::__private::assert_non_secret::<$fty>();
        };
    };
    ($fty:ty ; sensitive $(, $($rest:tt)*)?) => {};
    ($fty:ty ; $other:ident $(= $v:ident $( ( step = $step:expr ) )? )? $(, $($rest:tt)*)?) => {
        $crate::__check_non_secret_if_needed!($fty ; $($($rest)*)?);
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

/// Parse optional `, ui = ...`, `, advanced`, and `, sensitive` modifiers (internal to [`section!`]).
#[doc(hidden)]
#[macro_export]
macro_rules! __field_tail {
    () => {
        (::core::option::Option::<$crate::UiHint>::None, false, false)
    };
    (advanced) => {
        (::core::option::Option::<$crate::UiHint>::None, true, false)
    };
    (sensitive) => {
        (::core::option::Option::<$crate::UiHint>::None, false, true)
    };
    (advanced, sensitive) => {
        (::core::option::Option::<$crate::UiHint>::None, true, true)
    };
    (sensitive, advanced) => {
        (::core::option::Option::<$crate::UiHint>::None, true, true)
    };
    (ui = $ui:ident) => {
        ($crate::__ui!($ui), false, false)
    };
    (ui = $ui:ident ( step = $step:expr )) => {
        ($crate::__ui!($ui(step = $step)), false, false)
    };
    (ui = $ui:ident, advanced) => {
        ($crate::__ui!($ui), true, false)
    };
    (ui = $ui:ident ( step = $step:expr ), advanced) => {
        ($crate::__ui!($ui(step = $step)), true, false)
    };
    (ui = $ui:ident, sensitive) => {
        ($crate::__ui!($ui), false, true)
    };
    (ui = $ui:ident ( step = $step:expr ), sensitive) => {
        ($crate::__ui!($ui(step = $step)), false, true)
    };
    (ui = $ui:ident, advanced, sensitive) => {
        ($crate::__ui!($ui), true, true)
    };
    (ui = $ui:ident, sensitive, advanced) => {
        ($crate::__ui!($ui), true, true)
    };
    (ui = $ui:ident ( step = $step:expr ), advanced, sensitive) => {
        ($crate::__ui!($ui(step = $step)), true, true)
    };
    (ui = $ui:ident ( step = $step:expr ), sensitive, advanced) => {
        ($crate::__ui!($ui(step = $step)), true, true)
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

/// Emit `$($item)*` when `ouro-config` is built with feature `schema`, or nothing otherwise.
///
/// Evaluated against `ouro-config`'s own features so downstream crates using [`section!`] or
/// [`section_type!`] never need a direct `schemars` dependency.
#[cfg(feature = "schema")]
#[doc(hidden)]
#[macro_export]
macro_rules! __if_schema {
    ($($item:tt)*) => {
        $($item)*
    };
}

/// Emit nothing when `ouro-config` is built without feature `schema`.
#[cfg(not(feature = "schema"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __if_schema {
    ($($item:tt)*) => {};
}

/// Emit the first branch when `ouro-config` is built with feature `schema`, else the second.
#[cfg(feature = "schema")]
#[doc(hidden)]
#[macro_export]
macro_rules! __if_schema_else {
    ([ $($yes:tt)* ] [ $($no:tt)* ]) => {
        $($yes)*
    };
}

/// Emit the second branch when `ouro-config` is built without feature `schema`.
#[cfg(not(feature = "schema"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __if_schema_else {
    ([ $($yes:tt)* ] [ $($no:tt)* ]) => {
        $($no)*
    };
}
