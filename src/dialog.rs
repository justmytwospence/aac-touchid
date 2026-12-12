//! Native credential entry and Notification Center banners.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::panel::{self, Row};

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum EntryKind {
    Unlock,
    ClientId,
    ClientSecret,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct EntryRequest {
    pub kind: EntryKind,
    pub rows: Vec<Row>,
    pub retry: Option<String>,
    pub timeout_secs: u64,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) struct EntryPresentation {
    pub title: &'static str,
    pub label: &'static str,
    pub button: &'static str,
    pub instructions: &'static str,
    pub secure: bool,
}

#[cfg(any(target_os = "macos", test))]
impl EntryKind {
    pub(crate) fn presentation(self) -> EntryPresentation {
        match self {
            Self::Unlock => EntryPresentation {
                title: "Unlock Bitwarden",
                label: "Master password",
                button: "Unlock",
                instructions: "Enter your master password to unlock agent requests.",
                secure: true,
            },
            Self::ClientId => EntryPresentation {
                title: "Log in to Bitwarden",
                label: "Client ID",
                button: "Next",
                instructions: "Find your personal API key in the web vault under Settings → Security → Keys → View API key.",
                secure: false,
            },
            Self::ClientSecret => EntryPresentation {
                title: "Log in to Bitwarden",
                label: "Client secret",
                button: "Log in",
                instructions: "Enter the client secret from the same API key.",
                secure: true,
            },
        }
    }
}

/// `None` if cancelled, timed out, empty or the child failed.
pub(crate) async fn ask(request: EntryRequest) -> Option<Zeroizing<String>> {
    let body = Zeroizing::new(serde_json::to_vec(&request).ok()?);
    let reply = panel::exchange("entry", &body, request.timeout_secs)
        .await
        .ok()??;
    parse_reply(&reply)
}

fn parse_reply(reply: &[u8]) -> Option<Zeroizing<String>> {
    let value = Zeroizing::new(serde_json::from_slice::<Option<String>>(reply).ok()??);
    (!value.is_empty()).then_some(value)
}

const NOTIFY: &str = r#"on run argv
  display notification (item 1 of argv) with title "Bitwarden agent access" sound name "Glass"
end run"#;

/// Post a notification-center banner. Fire and forget.
pub fn notify(message: String) {
    tokio::spawn(async move {
        let _ = tokio::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(NOTIFY)
            .arg(message)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_actions_and_masking() {
        for (kind, title, label, button, secure) in [
            (
                EntryKind::Unlock,
                "Unlock Bitwarden",
                "Master password",
                "Unlock",
                true,
            ),
            (
                EntryKind::ClientId,
                "Log in to Bitwarden",
                "Client ID",
                "Next",
                false,
            ),
            (
                EntryKind::ClientSecret,
                "Log in to Bitwarden",
                "Client secret",
                "Log in",
                true,
            ),
        ] {
            let p = kind.presentation();
            assert_eq!(
                (p.title, p.label, p.button, p.secure),
                (title, label, button, secure)
            );
            assert!(!p.instructions.is_empty());
        }
    }

    #[test]
    fn entry_reply_preserves_whitespace_and_escapes() {
        for reply in [b"null".as_slice(), b"\"\"", b"{bad json}"] {
            assert!(parse_reply(reply).is_none());
        }
        assert_eq!(
            parse_reply(br#""  example  ""#)
                .as_deref()
                .map(String::as_str),
            Some("  example  ")
        );
        assert_eq!(
            parse_reply(br#""a\"b\\c""#).as_deref().map(String::as_str),
            Some("a\"b\\c")
        );
    }
}
