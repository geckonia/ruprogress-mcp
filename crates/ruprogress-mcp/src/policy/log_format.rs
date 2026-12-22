/// `REDMINE_MCP_LOG_FORMAT`: cosmetic only, does not change what is logged
/// (OB8). `Json` is one `tracing_subscriber` JSON object per line, for a log
/// aggregator; `Text` (default) is the existing human-readable format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    /// Parses `REDMINE_MCP_LOG_FORMAT`'s two accepted values. `None` for
    /// anything else, including an empty string — the caller decides what
    /// that means (an unset var vs. a rejected one).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LogFormat;

    #[test]
    fn log_format_parses_its_two_values_and_rejects_anything_else() {
        assert_eq!(LogFormat::parse("text"), Some(LogFormat::Text));
        assert_eq!(LogFormat::parse("json"), Some(LogFormat::Json));
        assert_eq!(LogFormat::parse("JSON"), None);
        assert_eq!(LogFormat::parse(""), None);
        assert_eq!(LogFormat::default(), LogFormat::Text);
    }

    #[test]
    fn log_format_labels_are_its_parse_values() {
        for format in [LogFormat::Text, LogFormat::Json] {
            assert_eq!(LogFormat::parse(format.label()), Some(format));
        }
    }
}
