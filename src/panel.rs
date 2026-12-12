//! Native AppKit dialogs run in children of the listener. Esc denies an
//! approval; Return follows the request's `default_choice`. Allow still needs
//! Touch ID. Replies come back on private pipes.

use std::process::{ExitCode, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::warn;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub label: String,
    pub minutes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub title: String,
    pub rows: Vec<Row>,
    pub note: Option<String>,
    /// Allow buttons, in order, after Deny.
    pub choices: Vec<Choice>,
    /// Index into `choices` of the button Return presses.
    pub default_choice: Option<usize>,
    /// Completes "Bitwarden is trying to ..." on the Touch ID sheet.
    pub touch_reason: String,
    pub timeout_secs: u64,
    /// Placeholder of a secure text field the human fills in (`ask:`).
    pub input: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Approved {
        choice: usize,
        #[serde(default)]
        value: Option<String>,
    },
    Denied,
    TimedOut,
    Unavailable,
}

/// Show the panel in a child process and wait for its decision.
pub async fn ask(prompt: &Prompt) -> Decision {
    match run_child(prompt).await {
        Ok(d) => d,
        Err(e) => {
            warn!("approval panel failed: {e}");
            Decision::Denied
        }
    }
}

async fn run_child(prompt: &Prompt) -> Result<Decision, String> {
    let body = Zeroizing::new(serde_json::to_vec(prompt).map_err(|_| "encode panel request")?);
    let Some(buf) = exchange("prompt", &body, prompt.timeout_secs).await? else {
        return Ok(Decision::TimedOut);
    };
    let line = buf.split(|b| *b == b'\n').next().unwrap_or_default();
    serde_json::from_slice(line).map_err(|_| "unreadable panel reply".to_string())
}

pub(crate) async fn exchange(
    command: &str,
    body: &[u8],
    timeout_secs: u64,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let exe = std::env::current_exe().map_err(|_| "locate dialog executable")?;
    let mut child = Command::new(exe)
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "start dialog")?;
    let mut stdin = child.stdin.take().ok_or("no dialog input pipe")?;
    let mut stdout = child.stdout.take().ok_or("no dialog output pipe")?;
    let mut buf = Zeroizing::new(Vec::new());
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs.saturating_add(10)),
        async {
            stdin
                .write_all(body)
                .await
                .map_err(|_| "write dialog request")?;
            drop(stdin);
            stdout
                .read_to_end(&mut buf)
                .await
                .map_err(|_| "read dialog reply")?;
            let status = child.wait().await.map_err(|_| "wait for dialog")?;
            status
                .success()
                .then_some(())
                .ok_or("dialog exited unsuccessfully")
        },
    )
    .await;
    match result {
        Err(_) => {
            let _ = child.kill().await;
            Ok(None)
        }
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(())) => Ok(Some(buf)),
    }
}

/// The `prompt` subcommand: read a [`Prompt`] on stdin, print a [`Decision`].
pub fn child_main() -> ExitCode {
    use std::io::Read;
    let mut input = Zeroizing::new(Vec::new());
    if std::io::stdin().read_to_end(&mut input).is_err() {
        println!("{{\"decision\":\"denied\"}}");
        return ExitCode::FAILURE;
    }
    let Ok(prompt) = serde_json::from_slice::<Prompt>(&input) else {
        println!("{{\"decision\":\"denied\"}}");
        return ExitCode::FAILURE;
    };
    let decision = imp::run(&prompt);
    match serde_json::to_string(&decision) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

/// The `entry` subcommand: credential input only, never an approval decision.
pub fn entry_main() -> ExitCode {
    use std::io::Read;

    let mut input = Zeroizing::new(Vec::new());
    if std::io::stdin().read_to_end(&mut input).is_err() {
        return ExitCode::FAILURE;
    }
    let Ok(request) = serde_json::from_slice::<crate::dialog::EntryRequest>(&input) else {
        return ExitCode::FAILURE;
    };
    let reply = imp::entry(&request);
    match serde_json::to_writer(std::io::stdout().lock(), &reply.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{Decision, Prompt, Zeroizing};
    use crate::dialog::EntryRequest;

    pub fn entry(_request: &EntryRequest) -> Option<Zeroizing<String>> {
        None
    }

    pub fn run(_p: &Prompt) -> Decision {
        Decision::Unavailable
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::cell::Cell;
    use std::ptr::NonNull;
    use std::time::{Duration, Instant};

    use block2::RcBlock;
    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2_app_kit::{
        NSAlert, NSAlertFirstButtonReturn, NSApplication, NSApplicationActivationPolicy,
        NSBorderType, NSButton, NSColor, NSFloatingWindowLevel, NSFont, NSGridCellPlacement,
        NSGridView, NSImage, NSImageView, NSLayoutAttribute, NSModalResponse, NSModalResponseAbort,
        NSScrollView, NSSecureTextField, NSSound, NSStackView, NSTextField,
        NSUserInterfaceLayoutOrientation, NSView, NSWindowCollectionBehavior,
    };
    use objc2_foundation::{
        NSArray, NSPoint, NSRunLoop, NSRunLoopCommonModes, NSSize, NSString, NSTimer,
    };

    use super::{Decision, Prompt, Row, Zeroizing};
    use crate::dialog::EntryRequest;
    use crate::touchid::{self, Outcome};

    const ARM_DELAY: Duration = Duration::from_secs(1);

    fn clock(left: Duration) -> String {
        let s = left.as_secs();
        format!("Expires in {}:{:02}", s / 60, s % 60)
    }

    pub fn run(p: &Prompt) -> Decision {
        if let Err(e) = touchid::availability() {
            eprintln!("aac-touchid prompt: Touch ID unavailable ({e})");
            return Decision::Unavailable;
        }
        let Some(mtm) = MainThreadMarker::new() else {
            return Decision::Denied;
        };
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let deadline = Instant::now() + Duration::from_secs(p.timeout_secs);
        if let Some(sound) = NSSound::soundNamed(&NSString::from_str("Glass")) {
            sound.play();
        }
        let mut notice = String::new();
        while Instant::now() < deadline {
            match pass(mtm, &app, p, deadline, &notice) {
                Pass::Done(d) => return d,
                Pass::Again(n) => notice = n,
            }
        }
        Decision::TimedOut
    }

    enum Pass {
        Done(Decision),
        Again(String),
    }

    fn pass(
        mtm: MainThreadMarker,
        app: &Retained<NSApplication>,
        p: &Prompt,
        deadline: Instant,
        notice: &str,
    ) -> Pass {
        let spec = AlertSpec::approval(p, notice);
        let (choice, value) = match show(mtm, app, &spec, deadline) {
            ModalResult::Cancel => return Pass::Done(Decision::Denied),
            ModalResult::Timeout => return Pass::Done(Decision::TimedOut),
            ModalResult::Submit(choice, value) => (choice, value),
        };
        if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
            return Pass::Again("Enter a value first.".to_string());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match touchid::confirm_blocking(&p.touch_reason, left) {
            Outcome::Approved => Pass::Done(Decision::Approved {
                choice,
                value: value.map(|mut v| std::mem::take(&mut *v)),
            }),
            Outcome::Denied => {
                Pass::Again("Touch ID was cancelled. Choose again or Deny.".to_string())
            }
            Outcome::TimedOut => Pass::Done(Decision::TimedOut),
            Outcome::Unavailable => Pass::Done(Decision::Unavailable),
        }
    }

    pub fn entry(request: &EntryRequest) -> Option<Zeroizing<String>> {
        let mtm = MainThreadMarker::new()?;
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let ui = request.kind.presentation();
        let spec = AlertSpec {
            title: ui.title,
            symbol: "lock.fill",
            instructions: Some(ui.instructions),
            rows: &request.rows,
            note: (!request.rows.is_empty()).then_some(crate::serve::NOTE),
            notice: request.retry.as_deref(),
            input: Some(Input {
                label: ui.label,
                placeholder: None,
                secure: ui.secure,
            }),
            cancel: "Cancel",
            actions: vec![ui.button],
            default_choice: Some(0),
            arm_delay: Duration::ZERO,
        };
        let deadline = Instant::now().checked_add(Duration::from_secs(request.timeout_secs))?;
        match show(mtm, &app, &spec, deadline) {
            ModalResult::Submit(0, Some(value)) if !value.is_empty() => Some(value),
            _ => None,
        }
    }

    struct Input<'a> {
        label: &'a str,
        placeholder: Option<&'a str>,
        secure: bool,
    }

    struct AlertSpec<'a> {
        title: &'a str,
        symbol: &'a str,
        instructions: Option<&'a str>,
        rows: &'a [Row],
        note: Option<&'a str>,
        notice: Option<&'a str>,
        input: Option<Input<'a>>,
        cancel: &'a str,
        actions: Vec<&'a str>,
        default_choice: Option<usize>,
        arm_delay: Duration,
    }

    impl<'a> AlertSpec<'a> {
        fn approval(p: &'a Prompt, notice: &'a str) -> Self {
            Self {
                title: &p.title,
                symbol: "key.fill",
                instructions: None,
                rows: &p.rows,
                note: p.note.as_deref(),
                notice: (!notice.is_empty()).then_some(notice),
                input: p.input.as_deref().map(|hint| Input {
                    label: "Value",
                    placeholder: Some(hint),
                    secure: true,
                }),
                cancel: "Deny",
                actions: p.choices.iter().map(|c| c.label.as_str()).collect(),
                default_choice: p.default_choice,
                arm_delay: ARM_DELAY,
            }
        }
    }

    enum ModalResult {
        Cancel,
        Timeout,
        Submit(usize, Option<Zeroizing<String>>),
    }

    fn modal_result(
        response: NSModalResponse,
        actions: usize,
        read: impl FnOnce() -> Option<Zeroizing<String>>,
    ) -> ModalResult {
        if response == NSModalResponseAbort {
            return ModalResult::Timeout;
        }
        let Some(index) = response
            .checked_sub(NSAlertFirstButtonReturn + 1)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n < actions)
        else {
            return ModalResult::Cancel;
        };
        ModalResult::Submit(index, read())
    }

    const VALUE_WIDTH: f64 = 320.0;
    const DETAIL_HEIGHT: f64 = 260.0;

    // Pairing also has a Device row, but no agent claims to group separately.
    fn ordered_rows(rows: &[Row]) -> (Vec<&Row>, usize) {
        if !rows.iter().any(|r| r.label == "Agent") {
            return (rows.iter().collect(), rows.len());
        }
        let (mut resources, who): (Vec<_>, Vec<_>) = rows
            .iter()
            .partition(|r| !matches!(r.label.as_str(), "Agent" | "Device" | "Reason"));
        let split = resources.len();
        resources.extend(who);
        (resources, split)
    }

    fn wrapping(mtm: MainThreadMarker, text: &str) -> Retained<NSTextField> {
        let label = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
        label.setPreferredMaxLayoutWidth(VALUE_WIDTH);
        label
            .widthAnchor()
            .constraintEqualToConstant(VALUE_WIDTH)
            .setActive(true);
        label
    }

    fn request_grid(
        mtm: MainThreadMarker,
        rows: &[Row],
        note: Option<&str>,
    ) -> Retained<NSGridView> {
        let (ordered, split) = ordered_rows(rows);
        let mut cells = Vec::new();
        let mut add_row = |label: &str, value: &NSView| {
            let l = NSTextField::labelWithString(&NSString::from_str(label), mtm);
            l.setTextColor(Some(&NSColor::secondaryLabelColor()));
            cells.push(NSArray::<NSView>::from_slice(&[&l, value]));
        };
        for r in ordered {
            let v = wrapping(mtm, &r.value);
            v.setSelectable(true);
            if matches!(r.label.as_str(), "Item" | "Releases")
                || r.label
                    .strip_prefix("Item ")
                    .is_some_and(|n| n.parse::<usize>().is_ok())
            {
                v.setFont(Some(
                    &NSFont::boldSystemFontOfSize(NSFont::systemFontSize()),
                ));
            }
            add_row(&r.label, &v);
        }
        if let Some(note) = note {
            let text = wrapping(mtm, note);
            text.setFont(Some(&NSFont::systemFontOfSize(
                NSFont::smallSystemFontSize(),
            )));
            text.setTextColor(Some(&NSColor::secondaryLabelColor()));
            add_row("", &text);
        }
        let refs: Vec<_> = cells.iter().map(|r| &**r).collect();
        let grid = NSGridView::gridViewWithViews(&NSArray::from_slice(&refs), mtm);
        grid.columnAtIndex(0)
            .setXPlacement(NSGridCellPlacement::Trailing);
        grid.columnAtIndex(1)
            .setXPlacement(NSGridCellPlacement::Leading);
        grid.setYPlacement(NSGridCellPlacement::Top);
        grid.setColumnSpacing(12.0);
        grid.setRowSpacing(6.0);
        if split > 0 && split < rows.len() {
            grid.rowAtIndex(split as isize).setTopPadding(6.0);
        }
        grid
    }

    fn add_details(mtm: MainThreadMarker, stack: &NSStackView, spec: &AlertSpec<'_>) {
        if spec.rows.is_empty() && spec.note.is_none() {
            return;
        }
        let grid = request_grid(mtm, spec.rows, spec.note);
        let size = grid.fittingSize();
        if size.height <= DETAIL_HEIGHT {
            stack.addArrangedSubview(&grid);
            return;
        }
        let scroll = NSScrollView::new(mtm);
        scroll.setBorderType(NSBorderType::NoBorder);
        scroll.setDrawsBackground(false);
        scroll.setHasVerticalScroller(true);
        grid.setFrameSize(size);
        scroll.setDocumentView(Some(&grid));
        // Account for non-overlay scrollbars when Always Show Scroll Bars is enabled.
        scroll.setFrameSize(NSSize::new(size.width, DETAIL_HEIGHT));
        let width = size.width + (size.width - scroll.contentSize().width).max(0.0);
        scroll
            .widthAnchor()
            .constraintEqualToConstant(width)
            .setActive(true);
        scroll
            .heightAnchor()
            .constraintEqualToConstant(DETAIL_HEIGHT)
            .setActive(true);
        stack.addArrangedSubview(&scroll);
        if !grid.isFlipped() {
            grid.scrollPoint(NSPoint::new(0.0, size.height - DETAIL_HEIGHT));
        }
    }

    fn show(
        mtm: MainThreadMarker,
        app: &Retained<NSApplication>,
        spec: &AlertSpec<'_>,
        deadline: Instant,
    ) -> ModalResult {
        if Instant::now() >= deadline {
            return ModalResult::Timeout;
        }
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str(spec.title));
        if let Some(info) = spec.instructions {
            alert.setInformativeText(&NSString::from_str(info));
        }
        if let Some(icon) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(spec.symbol),
            None,
        ) {
            // SAFETY: a plain image set on an alert we own.
            unsafe { alert.setIcon(Some(&icon)) };
        }
        let stack = NSStackView::new(mtm);
        stack.setOrientation(NSUserInterfaceLayoutOrientation::Vertical);
        stack.setAlignment(NSLayoutAttribute::Leading);
        stack.setSpacing(12.0);
        add_details(mtm, &stack, spec);
        if let Some(notice) = spec.notice {
            let warning = NSStackView::new(mtm);
            if let Some(icon) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("exclamationmark.triangle.fill"),
                Some(&NSString::from_str("Warning")),
            ) {
                warning.addArrangedSubview(&NSImageView::imageViewWithImage(&icon, mtm));
            }
            warning.addArrangedSubview(&wrapping(mtm, notice));
            stack.addArrangedSubview(&warning);
        }
        let field = spec.input.as_ref().map(|input| {
            let label = NSTextField::labelWithString(&NSString::from_str(input.label), mtm);
            let f = if input.secure {
                NSSecureTextField::new(mtm).into_super()
            } else {
                NSTextField::new(mtm)
            };
            if let Some(hint) = input.placeholder {
                f.setPlaceholderString(Some(&NSString::from_str(hint)));
            }
            f.widthAnchor()
                .constraintEqualToConstant(VALUE_WIDTH)
                .setActive(true);
            stack.addArrangedSubview(&label);
            stack.setCustomSpacing_afterView(4.0, &label);
            stack.addArrangedSubview(&f);
            f
        });
        let left = deadline.saturating_duration_since(Instant::now());
        let countdown = NSTextField::labelWithString(&NSString::from_str(&clock(left)), mtm);
        countdown.setTextColor(Some(&NSColor::secondaryLabelColor()));
        countdown.setFont(Some(&NSFont::monospacedDigitSystemFontOfSize_weight(
            NSFont::smallSystemFontSize(),
            0.0,
        )));
        stack.addArrangedSubview(&countdown);
        stack.setFrameSize(stack.fittingSize());
        alert.setAccessoryView(Some(&stack));

        let cancel = alert.addButtonWithTitle(&NSString::from_str(spec.cancel));
        cancel.setKeyEquivalent(&NSString::from_str("\u{1b}"));
        let arm_delay = spec.arm_delay;
        let mut buttons: Vec<Retained<NSButton>> = Vec::new();
        for (i, label) in spec.actions.iter().enumerate() {
            let b = alert.addButtonWithTitle(&NSString::from_str(label));
            let key = if spec.default_choice == Some(i) {
                "\r"
            } else {
                ""
            };
            b.setKeyEquivalent(&NSString::from_str(key));
            b.setEnabled(arm_delay.is_zero());
            buttons.push(b);
        }
        alert.layout();
        let window = alert.window();
        window.setLevel(NSFloatingWindowLevel);
        window.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces
                | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        if let Some(f) = &field {
            let fv: &NSView = f;
            window.setInitialFirstResponder(Some(fv));
        }
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        // Arming delay and countdown, fired inside the modal loop.

        let started = Instant::now();
        let armed = Cell::new(arm_delay.is_zero());
        let timer_app = app.clone();
        let block = RcBlock::new(move |_t: NonNull<NSTimer>| {
            if !armed.get() && started.elapsed() >= arm_delay {
                armed.set(true);
                for b in &buttons {
                    b.setEnabled(true);
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            countdown.setStringValue(&NSString::from_str(&clock(left)));
            if left.is_zero() {
                timer_app.abortModal();
            }
        });
        // SAFETY: the block only touches main-thread objects, on the main thread.
        let timer = unsafe { NSTimer::timerWithTimeInterval_repeats_block(0.25, true, &block) };
        // SAFETY: common modes include the modal panel mode.
        unsafe { NSRunLoop::currentRunLoop().addTimer_forMode(&timer, NSRunLoopCommonModes) };

        let response = alert.runModal();
        timer.invalidate();

        if Instant::now() >= deadline {
            return ModalResult::Timeout;
        }
        modal_result(response, spec.actions.len(), || {
            field.map(|f| Zeroizing::new(f.stringValue().to_string()))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::panel::Choice;

        #[test]
        fn resources_precede_claims_without_losing_rows() {
            for (input, expected, split) in [
                (
                    vec!["Agent", "Device", "Item", "Username", "Releases", "Reason"],
                    vec!["Item", "Username", "Releases", "Agent", "Device", "Reason"],
                    3,
                ),
                (
                    vec!["Agent", "Device", "Item", "Reason"],
                    vec!["Item", "Agent", "Device", "Reason"],
                    1,
                ),
                (
                    vec!["Agent", "Device", "Item 1", "Item 2", "Reason"],
                    vec!["Item 1", "Item 2", "Agent", "Device", "Reason"],
                    2,
                ),
                (
                    vec!["Device", "Pairing code"],
                    vec!["Device", "Pairing code"],
                    2,
                ),
            ] {
                let rows: Vec<_> = input
                    .iter()
                    .map(|label| Row {
                        label: label.to_string(),
                        value: String::new(),
                    })
                    .collect();
                let (ordered, boundary) = ordered_rows(&rows);
                assert_eq!(boundary, split);
                assert_eq!(
                    ordered.iter().map(|r| r.label.as_str()).collect::<Vec<_>>(),
                    expected
                );
            }
        }

        #[test]
        fn approval_keeps_scope_labels_and_shortcuts() {
            let mut p = Prompt {
                title: String::new(),
                rows: vec![],
                note: None,
                choices: vec![
                    Choice {
                        label: "Allow once".into(),
                        minutes: None,
                    },
                    Choice {
                        label: "Allow 15 min".into(),
                        minutes: Some(15),
                    },
                ],
                default_choice: Some(1),
                touch_reason: String::new(),
                timeout_secs: 60,
                input: None,
            };
            let spec = AlertSpec::approval(&p, "");
            assert_eq!(spec.actions, ["Allow once", "Allow 15 min"]);
            assert_eq!(spec.default_choice, Some(1));
            assert_eq!(spec.arm_delay, Duration::from_secs(1));
            p.default_choice = None;
            assert_eq!(AlertSpec::approval(&p, "").default_choice, None);
        }

        #[test]
        fn only_known_actions_read_the_field() {
            let first = NSAlertFirstButtonReturn;
            for code in [first, first - 1, first + 3, isize::MIN] {
                assert!(matches!(
                    modal_result(code, 2, || unreachable!()),
                    ModalResult::Cancel
                ));
            }
            assert!(matches!(
                modal_result(NSModalResponseAbort, 2, || unreachable!()),
                ModalResult::Timeout
            ));
            for index in 0..2 {
                assert!(
                    matches!(modal_result(first + 1 + index as isize, 2, || None), ModalResult::Submit(i, None) if i == index)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_round_trips() {
        let p = Prompt {
            title: "Share a password".into(),
            rows: vec![Row {
                label: "Item".into(),
                value: "GitHub".into(),
            }],
            note: Some("n".into()),
            choices: vec![Choice {
                label: "Allow once".into(),
                minutes: None,
            }],
            default_choice: Some(0),
            touch_reason: "share GitHub".into(),
            timeout_secs: 60,
            input: None,
        };
        let json = serde_json::to_string(&p).expect("ser");
        assert_eq!(serde_json::from_str::<Prompt>(&json).expect("de"), p);
    }

    #[test]
    fn decisions_parse() {
        let d: Decision = serde_json::from_str(r#"{"decision":"approved","choice":1}"#).expect("a");
        assert!(matches!(
            d,
            Decision::Approved {
                choice: 1,
                value: None
            }
        ));
        for (s, ok) in [
            (r#"{"decision":"denied"}"#, true),
            (r#"{"decision":"timed_out"}"#, true),
            (r#"{"decision":"unavailable"}"#, true),
            (r#"{"decision":"maybe"}"#, false),
        ] {
            assert_eq!(serde_json::from_str::<Decision>(s).is_ok(), ok, "{s}");
        }
    }
}
