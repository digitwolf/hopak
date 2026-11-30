//! Rendering an error with its causes, for text that leaves the process: a log field, a line of `wgmesh
//! status`, the text of a `Notice` about the peer's own object (skill references, api-and-errors.md §7).
//!
//! It lives here, in the one crate every other crate depends on, so that the adapters, the coordinator, the
//! agent and the command line share one copy (ISSUES #24 and #29). This crate itself logs nothing.

use std::error::Error;
use std::fmt;

/// The error and its causes, outermost first.
pub fn sources<'a>(error: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
    std::iter::successors(Some(error), |&error| error.source())
}

/// Renders an error with its whole cause chain, `outer: inner: root`.
///
/// `to_string()` and `%e` print the outer layer alone, because a message never repeats its source.
pub fn chain<'a>(error: &'a (dyn Error + 'static)) -> impl fmt::Display + 'a {
    fmt::from_fn(move |f| {
        let mut layers = sources(error);
        if let Some(first) = layers.next() {
            write!(f, "{first}")?;
        }
        layers.try_for_each(|layer| write!(f, ": {layer}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("reading the cache")]
    struct Outer {
        source: Inner,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("permission denied")]
    struct Inner;

    #[test]
    fn every_layer_is_printed_once_outermost_first() {
        let error = Outer { source: Inner };
        assert_eq!(chain(&error).to_string(), "reading the cache: permission denied");
        assert_eq!(sources(&error).count(), 2);
        assert_eq!(chain(&Inner).to_string(), "permission denied");
    }
}
