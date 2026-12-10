//! [`section_type!`](crate::section_type) macro and its TT-muncher helpers (E228).

/// Declare a nested typed configuration struct for use inside [`crate::section!`] or
/// [`crate::EnumMap`].
///
/// Emits private fields with getters, hand-written redacting `Debug`, `Default`, serde
/// `Serialize`/`Deserialize` (via `ouro_config::__private::serde`), `validate(prefix, errors)`,
/// compile-time [`NonSecret`](crate::NonSecret) bounds on every field NOT marked `, sensitive`,
/// and `impl NonSecret` for the struct iff none of its fields are `, sensitive`.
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
/// fn assert_non_secret<T: ouro_config::NonSecret>() {}
/// assert_non_secret::<SurfaceRender>();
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
            has_sensitive: false,
            fields: [],
            rest: [ $($body)* ]
        );
    };
}

/// Internal TT-muncher for [`section_type!`].
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_parse {
    (
        header: [ $(#[doc = $sdoc:literal])* $vis:vis struct $name:ident ],
        has_sensitive: $any_sens:ident,
        fields: [
            $(
                {
                    docs: [$($fdoc:literal),*],
                    name: $field:ident,
                    ty: $fty:ty,
                    default: $default:expr,
                    sens: $sens:ident,
                    mods: [$($mods:tt)*]
                }
            )*
        ],
        rest: []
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
                    transform = $name::__ouro_schema_transform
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
                    $crate::__section_type_debug_field!(s, $field, &self.$field, $sens);
                )*
                s.finish()
            }
        }

        impl ::core::default::Default for $name {
            fn default() -> Self {
                Self { $( $field: $default, )* }
            }
        }

        $(
            $crate::__section_type_check_non_secret!($fty, $sens);
        )*

        $crate::__section_type_impl_non_secret!($name, $any_sens);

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
                    $crate::__section_type_validate!(
                        self.$field, prefix, ::core::stringify!($field), errors, $sens ; $($mods)*
                    );
                )*
            }

            $crate::__if_schema! {
                #[doc(hidden)]
                pub fn __ouro_schema_transform(
                    schema: &mut $crate::__private::schemars::Schema,
                ) {
                    const FIELDS: &[(&str, bool, ::core::option::Option<&str>)] = &[
                        $(
                            (
                                ::core::stringify!($field),
                                $sens,
                                $crate::__section_type_range_str!($($mods)*),
                            ),
                        )*
                    ];
                    $crate::__private::schemars::transform::Transform::transform(
                        &mut $crate::__private::SectionTypeSchemaTransform::new(FIELDS),
                        schema,
                    );
                }
            }
        }
    };
    // Field with `range = <pat>, check = <path>, sensitive;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , range = $range:pat , check = $check:path , sensitive ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: true,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: true, mods: [range = $range , check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Field with `range = <pat>, check = <path>;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , range = $range:pat , check = $check:path ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: $any_sens,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: false, mods: [range = $range , check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Field with `range = <pat>, sensitive;` or `range = <pat>;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , range = $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_collect_range!(
            header: $header,
            has_sensitive: $any_sens,
            fields: [ $($parsed)* ],
            docs: [$($fdoc),*],
            name: $field,
            ty: $fty,
            default: $default,
            acc: [],
            rest: [ $($tail)* ]
        );
    };
    // Field with `check = <path>, sensitive;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , check = $check:path , sensitive ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: true,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: true, mods: [check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Field with `check = <path>;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , check = $check:path ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: $any_sens,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: false, mods: [check = $check ,] } ],
            rest: [ $($tail)* ]
        );
    };
    // Plain field with `, sensitive;`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr , sensitive ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: true,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: true, mods: [] } ],
            rest: [ $($tail)* ]
        );
    };
    // Plain field without `range`, `check`, or `sensitive`
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        rest: [
            $(#[doc = $fdoc:literal])*
            $field:ident : $fty:ty = $default:expr ;
            $($tail:tt)*
        ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: $any_sens,
            fields: [ $($parsed)* { docs: [$($fdoc),*], name: $field, ty: $fty, default: $default, sens: false, mods: [] } ],
            rest: [ $($tail)* ]
        );
    };
}

/// Collect `range = <pat>` tokens up to `, sensitive;` or `;`.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_collect_range {
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
        fields: [ $($parsed:tt)* ],
        docs: $docs:tt,
        name: $field:ident,
        ty: $fty:ty,
        default: $default:expr,
        acc: [ $($acc:tt)+ ],
        rest: [ , sensitive ; $($tail:tt)* ]
    ) => {
        $crate::__section_type_parse!(
            header: $header,
            has_sensitive: true,
            fields: [ $($parsed)* { docs: $docs, name: $field, ty: $fty, default: $default, sens: true, mods: [range = $($acc)+ ,] } ],
            rest: [ $($tail)* ]
        );
    };
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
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
            has_sensitive: $any_sens,
            fields: [ $($parsed)* { docs: $docs, name: $field, ty: $fty, default: $default, sens: false, mods: [range = $($acc)+ ,] } ],
            rest: [ $($tail)* ]
        );
    };
    (
        header: $header:tt,
        has_sensitive: $any_sens:ident,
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
            has_sensitive: $any_sens,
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

/// Emit a redacted or plain `Debug` field for [`section_type!`].
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_debug_field {
    ($s:expr, $field:ident, $val:expr, true) => {
        $s.field(::core::stringify!($field), &"<redacted>");
    };
    ($s:expr, $field:ident, $val:expr, false) => {
        $s.field(::core::stringify!($field), $val);
    };
}

/// Enforce `NonSecret` on non-sensitive fields of [`section_type!`].
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_check_non_secret {
    ($fty:ty, true) => {};
    ($fty:ty, false) => {
        const _: () = {
            $crate::__private::assert_non_secret::<$fty>();
        };
    };
}

/// Implement `NonSecret` for a [`section_type!`] struct iff no field is `, sensitive`.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_impl_non_secret {
    ($name:ident, true) => {};
    ($name:ident, false) => {
        impl $crate::NonSecret for $name {}
    };
}

/// Emit validation checks for one field of [`section_type!`].
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_validate {
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr, $sens:ident ;) => {};
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr, $sens:ident ; range = $range:pat ,) => {
        if !::core::matches!($val, $range) {
            $errors.push($crate::FieldError::new(
                $prefix,
                $fname,
                $crate::FieldErrorKind::OutOfRange {
                    expected: ::core::stringify!($range),
                },
            ));
        }
    };
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr, $sens:ident ; check = $check:path ,) => {
        if let ::core::result::Result::Err(kind) = $check(&$val) {
            let err = $crate::FieldError::new($prefix, $fname, kind);
            $errors.push($crate::__private::redact_field_error(err, $sens));
        }
    };
    ($val:expr, $prefix:expr, $fname:expr, $errors:expr, $sens:ident ; range = $range:pat , check = $check:path ,) => {
        $crate::__section_type_validate!($val, $prefix, $fname, $errors, $sens ; range = $range ,);
        $crate::__section_type_validate!($val, $prefix, $fname, $errors, $sens ; check = $check ,);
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

/// Extract an `Option<&'static str>` range literal from parsed [`section_type!`] field modifiers.
#[doc(hidden)]
#[macro_export]
macro_rules! __section_type_range_str {
    () => {
        ::core::option::Option::None
    };
    (range = $range:pat ,) => {
        ::core::option::Option::Some(::core::stringify!($range))
    };
    (check = $check:path ,) => {
        ::core::option::Option::None
    };
    (range = $range:pat , check = $check:path ,) => {
        ::core::option::Option::Some(::core::stringify!($range))
    };
}
