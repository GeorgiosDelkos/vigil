//! `vigil browse`: the app's main view full screen. What needs you, the fixes waiting for a
//! sweep to confirm them, and each target, beside the selected one in full; keys dismiss an
//! item, mark it fixed, or start a fix, which leaves the screen and asks to confirm it as `vigil
//! fix` does.
//!
//! It lays out what the core works out ([`PopoverView`]), as the popover does. [`App`] is the
//! screen's state and what each key does, without a terminal, so tests drive it and draw it
//! on ratatui's test backend.
//!
//! Every text from an advisory, the agent, a repository or a server goes through [`plain`] or
//! the detail views before it reaches a cell: a cell is written to the terminal as it is.

use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::crossterm::event::KeyEvent;
use ratatui::crossterm::event::KeyEventKind;
use ratatui::crossterm::event::KeyModifiers;
use ratatui::layout::Constraint;
use ratatui::layout::Layout;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::style::Modifier;
use ratatui::style::Style;
use ratatui::text::Line;
use ratatui::text::Span;
use ratatui::widgets::Block;
use ratatui::widgets::Borders;
use ratatui::widgets::List;
use ratatui::widgets::ListItem;
use ratatui::widgets::ListState;
use ratatui::widgets::Paragraph;
use ratatui::widgets::Wrap;
use vigil_core::FindingKey;
use vigil_core::Listed;
use vigil_core::PopoverView;
use vigil_core::Severity;
use vigil_core::plain;

use crate::style::Styled;
use crate::views;

/// What the list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    /// The open items, as the popover lists them.
    Open,
    /// Fixes reported, waiting for a sweep to confirm them.
    Waiting,
    /// Each target.
    Targets,
}

impl Tab {
    /// The tab after this one.
    fn next(self) -> Self {
        match self {
            Self::Open => Self::Waiting,
            Self::Waiting => Self::Targets,
            Self::Targets => Self::Open,
        }
    }
}

/// What a line typed at the bottom is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ask {
    /// The reason to dismiss the selected item.
    Dismiss,
    /// What the user did to fix the selected item.
    MarkFixed,
}

/// What the loop around [`App`] does after a key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Draw again.
    Stay,
    /// Leave.
    Quit,
    /// Read the view again.
    Reload,
    /// Dismiss the item with this key, for this reason.
    Dismiss(FindingKey, String),
    /// Mark the item with this key fixed, with this note.
    MarkFixed(FindingKey, String),
    /// Leave the screen and run the fix for this key, asking to confirm it.
    Fix(FindingKey),
    /// Leave the screen and run every fix on this target, asking to confirm them.
    FixAll(String),
}

/// The screen's state.
pub(crate) struct App {
    view: PopoverView,
    tab: Tab,
    selected: usize,
    scroll: u16,
    /// The line being typed, and what for.
    asking: Option<(Ask, String)>,
    /// One line about what the last key did.
    message: Option<String>,
    colour: bool,
}

/// The longest line typed at the bottom: a reason or a note, not an essay.
const ASK_LIMIT: usize = 500;

impl App {
    /// The screen for `view`, in colour when `colour`.
    pub(crate) fn new(view: PopoverView, colour: bool) -> Self {
        Self {
            view,
            tab: Tab::Open,
            selected: 0,
            scroll: 0,
            asking: None,
            message: None,
            colour,
        }
    }

    /// Shows `view` in place of the one shown, keeping the tab and, as near as it can, the
    /// place in the list.
    pub(crate) fn reload(&mut self, view: PopoverView) {
        self.view = view;
        self.selected = self.selected.min(self.len().saturating_sub(1));
        self.scroll = 0;
    }

    /// Says `message` on the bottom line until the next key.
    pub(crate) fn say(&mut self, message: &str) {
        self.message = Some(plain(message));
    }

    /// How many rows the list has.
    fn len(&self) -> usize {
        match self.tab {
            Tab::Open => self.view.items.len(),
            Tab::Waiting => self.view.reported.len(),
            Tab::Targets => self.view.targets.len(),
        }
    }

    /// The open item selected, on the open tab.
    fn item(&self) -> Option<&Listed> {
        match self.tab {
            Tab::Open => self.view.items.get(self.selected),
            Tab::Waiting | Tab::Targets => None,
        }
    }

    /// What `key` does.
    pub(crate) fn key(&mut self, key: KeyEvent) -> Step {
        if key.kind == KeyEventKind::Release {
            return Step::Stay;
        }
        self.message = None;
        if let Some((ask, mut line)) = self.asking.take() {
            return self.typed(ask, &mut line, key);
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => Step::Quit,
            KeyCode::Char('q') | KeyCode::Esc => Step::Quit,
            KeyCode::Down | KeyCode::Char('j') => self.go(1),
            KeyCode::Up | KeyCode::Char('k') => self.go(-1),
            KeyCode::Home | KeyCode::Char('g') => self.go(isize::MIN),
            KeyCode::End | KeyCode::Char('G') => self.go(isize::MAX),
            KeyCode::PageDown | KeyCode::Char(' ') => {
                self.scroll = self.scroll.saturating_add(10);
                Step::Stay
            }
            KeyCode::PageUp => {
                self.scroll = self.scroll.saturating_sub(10);
                Step::Stay
            }
            KeyCode::Tab => {
                self.tab = self.tab.next();
                self.selected = 0;
                self.scroll = 0;
                Step::Stay
            }
            KeyCode::Char('r') => Step::Reload,
            KeyCode::Char('d') => self.ask(Ask::Dismiss),
            KeyCode::Char('m') => self.ask(Ask::MarkFixed),
            KeyCode::Char('f') => self.fix(),
            _ => Step::Stay,
        }
    }

    /// Moves the selection by `by` rows, within the list.
    fn go(&mut self, by: isize) -> Step {
        let last = self.len().saturating_sub(1);
        self.selected = self.selected.saturating_add_signed(by).min(last);
        self.scroll = 0;
        Step::Stay
    }

    /// Starts typing the line `ask` needs, for an open item.
    fn ask(&mut self, ask: Ask) -> Step {
        if self.item().is_some() {
            self.asking = Some((ask, String::new()));
        } else {
            self.say("select an open item first (Tab to the open items)");
        }
        Step::Stay
    }

    /// The fix of the selected item, or of every item of the selected target.
    fn fix(&mut self) -> Step {
        if let Some(item) = self.item() {
            return Step::Fix(item.lead.key);
        }
        match self.tab {
            Tab::Targets => match self.view.targets.get(self.selected) {
                Some(target) if target.fix_all.is_some() => Step::FixAll(target.key.clone()),
                Some(_) => {
                    self.say("this target has no fixes to run together; fix its items one by one");
                    Step::Stay
                }
                None => Step::Stay,
            },
            Tab::Open | Tab::Waiting => {
                self.say("select an open item first (Tab to the open items)");
                Step::Stay
            }
        }
    }

    /// What `key` does to `line`, typed for `ask`.
    fn typed(&mut self, ask: Ask, line: &mut String, key: KeyEvent) -> Step {
        match key.code {
            KeyCode::Esc => return Step::Stay,
            KeyCode::Enter => {
                let text = line.trim().to_owned();
                let Some(item) = self.item() else {
                    return Step::Stay;
                };
                if text.is_empty() {
                    self.say("nothing typed; nothing was changed");
                    return Step::Stay;
                }
                let key = item.lead.key;
                return match ask {
                    Ask::Dismiss => Step::Dismiss(key, text),
                    Ask::MarkFixed => Step::MarkFixed(key, text),
                };
            }
            KeyCode::Backspace => drop(line.pop()),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Step::Stay;
            }
            // Only what prints and shows as itself: a pasted control, bidi or invisible
            // character never reaches the line.
            KeyCode::Char(c)
                if plain(&c.to_string()) == c.to_string() && line.chars().count() < ASK_LIMIT =>
            {
                line.push(c);
            }
            _ => {}
        }
        self.asking = Some((ask, std::mem::take(line)));
        Step::Stay
    }

    /// Draws the screen on `frame`.
    pub(crate) fn draw(&self, frame: &mut Frame<'_>) {
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        frame.render_widget(self.head(), head);
        let [list, detail] =
            Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                .areas(body);
        self.draw_list(frame, list);
        frame.render_widget(self.detail(), detail);
        frame.render_widget(self.foot(), foot);
    }

    /// `style`, or none without colour.
    fn paint(&self, style: Style) -> Style {
        if self.colour { style } else { Style::new() }
    }

    /// The headline and the counts, and the tabs.
    fn head(&self) -> Paragraph<'static> {
        let counts = &self.view.counts;
        let mut first = vec![Span::styled(
            plain(&self.view.headline),
            Style::new().add_modifier(Modifier::BOLD),
        )];
        for (severity, count) in [
            (Severity::Critical, counts.critical),
            (Severity::High, counts.high),
            (Severity::Medium, counts.medium),
            (Severity::Low, counts.low),
        ] {
            first.push(Span::raw("  "));
            let style = if count > 0 {
                self.paint(severity_style(severity))
            } else {
                Style::new()
            };
            first.push(Span::styled(format!("{severity} {count}"), style));
        }
        let mut tabs = Vec::new();
        for (tab, name) in [
            (Tab::Open, format!("Open ({})", self.view.items.len())),
            (
                Tab::Waiting,
                format!("Waiting for a sweep ({})", self.view.reported.len()),
            ),
            (
                Tab::Targets,
                format!("Targets ({})", self.view.targets.len()),
            ),
        ] {
            let style = if tab == self.tab {
                Style::new().add_modifier(Modifier::REVERSED)
            } else {
                Style::new()
            };
            tabs.push(Span::styled(format!(" {name} "), style));
            tabs.push(Span::raw(" "));
        }
        Paragraph::new(vec![Line::from(first), Line::from(tabs)])
    }

    /// The list of the tab shown.
    fn draw_list(&self, frame: &mut Frame<'_>, area: Rect) {
        let rows: Vec<ListItem<'static>> = match self.tab {
            Tab::Open => self.view.items.iter().map(|item| self.row(item)).collect(),
            Tab::Waiting => self
                .view
                .reported
                .iter()
                .map(|fix| {
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{:<9}", "waiting"),
                            self.paint(Style::new().fg(Color::Indexed(75))),
                        ),
                        Span::raw(plain(&format!("{} on {}", fix.item.name, fix.item.target))),
                    ]))
                })
                .collect(),
            Tab::Targets => self
                .view
                .targets
                .iter()
                .map(|target| {
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{:<28} ", plain(&target.label))),
                        Span::styled(
                            format!("{} open", target.open),
                            Style::new().add_modifier(Modifier::DIM),
                        ),
                    ]))
                })
                .collect(),
        };
        let empty = rows.is_empty();
        let list = List::new(rows)
            .block(Block::new().borders(Borders::RIGHT))
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        let mut state = ListState::default().with_selected((!empty).then_some(self.selected));
        frame.render_stateful_widget(list, area, &mut state);
    }

    /// One open item's row: its severity, what it is, and where.
    fn row(&self, item: &Listed) -> ListItem<'static> {
        let what = if item.others.is_empty() {
            item.lead.title.clone()
        } else {
            format!(
                "{} {}: {}",
                item.name,
                item.lead.version.as_deref().unwrap_or_default(),
                item.advisory_count.as_deref().unwrap_or_default()
            )
        };
        let mut spans = vec![
            Span::styled(
                format!("{:<9}", item.severity.to_string()),
                self.paint(severity_style(item.severity)),
            ),
            Span::raw(plain(&what)),
            Span::styled(
                format!("  {}", plain(&item.target)),
                Style::new().add_modifier(Modifier::DIM),
            ),
        ];
        if item.known_exploited {
            spans.insert(
                1,
                Span::styled("exploited ", self.paint(severity_style(Severity::Critical))),
            );
        }
        ListItem::new(Line::from(spans))
    }

    /// The selected row in full, as `vigil show` prints it, without colour.
    fn detail(&self) -> Paragraph<'static> {
        let mut text = Styled::new(false);
        match self.tab {
            Tab::Open => {
                if let Some(item) = self.view.items.get(self.selected) {
                    views::show(&mut text, item, None);
                } else {
                    text.add("Nothing is open.\n");
                }
            }
            Tab::Waiting => {
                if let Some(fix) = self.view.reported.get(self.selected) {
                    views::show(&mut text, &fix.item, Some(fix));
                } else {
                    text.add("No fix is waiting for a sweep to confirm it.\n");
                }
            }
            Tab::Targets => {
                if let Some(target) = self.view.targets.get(self.selected) {
                    let items: Vec<&Listed> = self
                        .view
                        .items
                        .iter()
                        .filter(|item| item.target_key == target.key)
                        .collect();
                    views::target(&mut text, target, &items);
                }
            }
        }
        Paragraph::new(text.into_string())
            .wrap(Wrap { trim: false })
            .scroll((self.scroll, 0))
            .block(Block::new().borders(Borders::NONE))
    }

    /// The bottom line: the line being typed, what the last key did, or the keys.
    fn foot(&self) -> Paragraph<'static> {
        let dim = Style::new().add_modifier(Modifier::DIM);
        if let Some((ask, line)) = &self.asking {
            let what = match ask {
                Ask::Dismiss => "Why dismiss it? ",
                Ask::MarkFixed => "What did you do to fix it? ",
            };
            return Paragraph::new(Line::from(vec![
                Span::styled(what, Style::new().add_modifier(Modifier::BOLD)),
                Span::raw(line.clone()),
                Span::styled("  (Enter to save, Esc to cancel)", dim),
            ]));
        }
        if let Some(message) = &self.message {
            return Paragraph::new(message.clone());
        }
        Paragraph::new(Span::styled(
            "↑↓ select  Tab switch  PgUp/PgDn scroll  f fix  d dismiss  m mark fixed  r reload  \
             q quit",
            dim,
        ))
    }
}

/// Whether the screen is up: raw mode and the alternate screen are on.
static SCREEN_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Puts the terminal back as it was when the screen is up; for a signal that ends the process.
pub(crate) fn leave_screen() {
    if SCREEN_UP.swap(false, std::sync::atomic::Ordering::SeqCst) {
        ratatui::restore();
    }
}

/// Starts the screen.
fn enter_screen() -> anyhow::Result<ratatui::DefaultTerminal> {
    let terminal = ratatui::try_init()?;
    SCREEN_UP.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(terminal)
}

/// What the screen asks of the rest of the CLI: the view as it is now, and what its keys do.
pub(crate) trait Actions {
    /// The view as the files have it now.
    fn view(&mut self) -> anyhow::Result<PopoverView>;
    /// Dismisses the item with `key` for `reason`; says what it did.
    fn dismiss(&mut self, key: FindingKey, reason: &str) -> anyhow::Result<String>;
    /// Marks the item with `key` fixed, with `note`; says what it did.
    fn mark_fixed(&mut self, key: FindingKey, note: &str) -> anyhow::Result<String>;
    /// Shows the fix for `key` and runs it once confirmed, at the plain terminal.
    fn fix(&mut self, key: FindingKey) -> anyhow::Result<()>;
    /// Shows every fix on `target` and runs them once confirmed, at the plain terminal.
    fn fix_all(&mut self, target: &str) -> anyhow::Result<()>;
}

/// Shows the screen until `q`, doing what each key asks through `actions`; in colour when
/// `colour`. Needs a terminal on stdin and stdout: there is nothing to see or press otherwise.
pub(crate) fn run(actions: &mut impl Actions, colour: bool) -> anyhow::Result<()> {
    use std::io::IsTerminal as _;

    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "vigil browse needs a terminal; `vigil status` and `vigil findings` print what it shows"
    );
    let mut app = App::new(actions.view()?, colour);
    let mut terminal = enter_screen()?;
    let ended = (|| -> anyhow::Result<()> {
        loop {
            terminal.draw(|frame| app.draw(frame))?;
            let ratatui::crossterm::event::Event::Key(key) = ratatui::crossterm::event::read()?
            else {
                continue;
            };
            let step = app.key(key);
            let fixing = matches!(step, Step::Fix(_) | Step::FixAll(_));
            if fixing {
                leave_screen();
            }
            match act(&mut app, actions, step) {
                Some(ended) => return ended,
                None if fixing => terminal = enter_screen()?,
                None => {}
            }
        }
    })();
    leave_screen();
    ended
}

/// Does `step` through `actions`; `Some` when the screen ends, with how.
fn act(app: &mut App, actions: &mut impl Actions, step: Step) -> Option<anyhow::Result<()>> {
    let done = match step {
        Step::Stay => return None,
        Step::Quit => return Some(Ok(())),
        Step::Reload => Ok(String::new()),
        Step::Dismiss(key, reason) => actions.dismiss(key, &reason),
        Step::MarkFixed(key, note) => actions.mark_fixed(key, &note),
        Step::Fix(key) => at_the_terminal(actions.fix(key)),
        Step::FixAll(target) => at_the_terminal(actions.fix_all(&target)),
    };
    match actions.view() {
        Ok(view) => app.reload(view),
        Err(e) => return Some(Err(e)),
    }
    match done {
        Ok(said) if said.is_empty() => {}
        Ok(said) => app.say(&said),
        Err(e) => app.say(&format!("error: {}", vigil_core::error_chain(&*e))),
    }
    None
}

/// What a fix that ran at the plain terminal came to, once the user has read it there: the
/// screen comes back after Enter.
fn at_the_terminal(ran: anyhow::Result<()>) -> anyhow::Result<String> {
    let said = match &ran {
        Ok(()) => "the fix ran".to_owned(),
        Err(e) => format!("error: {}", vigil_core::error_chain(&**e)),
    };
    crate::output::status(&format!("{said}; press Enter to return to vigil browse"));
    let mut line = String::new();
    drop(std::io::stdin().read_line(&mut line));
    ran.map(|()| said)
}

/// The colour of `severity`, as the styled output and the app give it.
fn severity_style(severity: Severity) -> Style {
    let style = Style::new();
    match severity {
        Severity::Critical => style.fg(Color::Indexed(203)).add_modifier(Modifier::BOLD),
        Severity::High => style.fg(Color::Indexed(209)),
        Severity::Medium => style.fg(Color::Indexed(221)),
        Severity::Low => style.fg(Color::Indexed(146)),
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use vigil_core::FixKind;
    use vigil_core::Open;
    use vigil_core::ReportedFix;

    use super::*;

    /// An open finding of xz with `key` and `title`, exploited when `exploited`.
    fn listed(key: &str, title: &str, exploited: bool) -> Listed {
        let at = "2026-11-05T11:00:00Z".parse().expect("a time");
        let lead = Open {
            key: key.parse().expect("a key"),
            severity: Severity::Critical,
            title: title.to_owned(),
            name: "xz".to_owned(),
            version: Some("5.6.0".to_owned()),
            component: None,
            advisories: vec!["CVE-2024-3094".to_owned()],
            place: "Homebrew formula xz".to_owned(),
            known_exploited: exploited,
            confidence: None,
            evidence: String::new(),
            explanation: "A backdoor.".to_owned(),
            fix: "Upgrade xz.".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade xz".to_owned()],
            fix_kind: FixKind::Run,
            first_seen: Some(at),
            new: true,
            fix_state: None,
        };
        Listed {
            id: lead.key.to_string(),
            target: "This Mac".to_owned(),
            target_key: "mac".to_owned(),
            name: "xz".to_owned(),
            severity: lead.severity,
            known_exploited: lead.known_exploited,
            lead,
            others: Vec::new(),
            needs_you: true,
            first_seen: Some(at),
            new: true,
            advisory_count: None,
            fix_scope: None,
            pending_fix: None,
        }
    }

    /// The screen with two open items and one fix waiting for a sweep.
    fn app(colour: bool) -> App {
        let mut view = vigil_core::popover_view(Vec::new());
        view.items = vec![
            listed("0000000000000001", "CVE-2024-3094 in xz 5.6.0", true),
            listed("0000000000000002", "CVE-2025-0001 in xz 5.6.0", false),
        ];
        view.reported = vec![ReportedFix {
            item: listed("0000000000000003", "CVE-2025-0002 in xz 5.6.0", false),
            status: "Fixed · the next sweep confirms it".to_owned(),
            summary: "upgraded".to_owned(),
            fixed_at: "2026-11-05T11:00:00Z".parse().expect("a time"),
        }];
        App::new(view, colour)
    }

    fn press(app: &mut App, code: KeyCode) -> Step {
        app.key(KeyEvent::from(code))
    }

    fn typed(app: &mut App, text: &str) {
        for c in text.chars() {
            assert_eq!(press(app, KeyCode::Char(c)), Step::Stay);
        }
    }

    /// What `app` draws on a screen `width` by `height`, row by row.
    fn screen(app: &App, width: u16, height: u16) -> (String, ratatui::buffer::Buffer) {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
        terminal.draw(|frame| app.draw(frame)).expect("it draws");
        let buffer = terminal.backend().buffer().clone();
        let mut text = String::new();
        for y in 0..height {
            for x in 0..width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        (text, buffer)
    }

    fn key(n: u64) -> FindingKey {
        format!("{n:016x}").parse().expect("a key")
    }

    #[test]
    fn keys_move_switch_and_say_what_to_do() {
        let mut app = app(false);
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Fix(key(1)));
        assert_eq!(press(&mut app, KeyCode::Char('j')), Step::Stay);
        assert_eq!(press(&mut app, KeyCode::Char('j')), Step::Stay);
        assert_eq!(
            press(&mut app, KeyCode::Char('f')),
            Step::Fix(key(2)),
            "stays on the last"
        );
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Fix(key(1)));
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Fix(key(2)));
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::End);
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Fix(key(2)));
        press(&mut app, KeyCode::Up);
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Fix(key(1)));

        assert_eq!(press(&mut app, KeyCode::Tab), Step::Stay);
        assert_eq!(press(&mut app, KeyCode::Char('d')), Step::Stay);
        assert!(
            app.asking.is_none(),
            "nothing to dismiss on the waiting tab"
        );
        assert!(
            app.message
                .as_deref()
                .unwrap_or_default()
                .contains("open item")
        );
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Stay);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.tab, Tab::Targets);
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Stay, "no target");
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.tab, Tab::Open);

        assert_eq!(press(&mut app, KeyCode::Char('r')), Step::Reload);
        assert_eq!(press(&mut app, KeyCode::Char('x')), Step::Stay);
        assert_eq!(
            press(&mut app, KeyCode::Char('c')),
            Step::Stay,
            "c alone is no Ctrl-C"
        );
        assert_eq!(press(&mut app, KeyCode::Char('q')), Step::Quit);
        assert_eq!(press(&mut app, KeyCode::Esc), Step::Quit);
        assert_eq!(
            app.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Step::Quit
        );
    }

    #[test]
    fn a_reason_is_typed_then_saved_and_never_holds_a_control_character() {
        let mut app = app(false);
        press(&mut app, KeyCode::Char('j'));
        press(&mut app, KeyCode::Char('d'));
        typed(&mut app, "patchedq");
        assert_eq!(press(&mut app, KeyCode::Backspace), Step::Stay);
        typed(&mut app, "\u{1b}\u{7}\u{202e}\u{200b}");
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Step::Dismiss(key(2), "patched".to_owned())
        );
        assert!(app.asking.is_none());

        press(&mut app, KeyCode::Char('m'));
        typed(&mut app, "  ");
        assert_eq!(press(&mut app, KeyCode::Enter), Step::Stay);
        assert!(
            app.message
                .as_deref()
                .unwrap_or_default()
                .contains("nothing typed")
        );

        press(&mut app, KeyCode::Char('m'));
        typed(&mut app, "upgraded by hand");
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Step::MarkFixed(key(2), "upgraded by hand".to_owned())
        );

        press(&mut app, KeyCode::Char('d'));
        typed(&mut app, "ab");
        assert_eq!(
            app.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Step::Stay
        );
        assert!(app.asking.is_none(), "Ctrl-C cancels the line");
        press(&mut app, KeyCode::Char('d'));
        typed(&mut app, "q");
        assert_eq!(
            press(&mut app, KeyCode::Esc),
            Step::Stay,
            "Esc cancels, q is text"
        );
        assert!(app.asking.is_none());
        press(&mut app, KeyCode::Char('d'));
        typed(&mut app, &"x".repeat(ASK_LIMIT + 5));
        let (_, line) = app.asking.as_ref().expect("still typing");
        assert_eq!(line.chars().count(), ASK_LIMIT);
    }

    #[test]
    fn the_screen_shows_the_list_and_the_selected_one_in_full() {
        let app = app(true);
        let (text, buffer) = screen(&app, 120, 30);
        for part in [
            "Open (2)",
            "Waiting for a sweep (1)",
            "critical exploited CVE-2024-3094 in xz 5.6.0",
            "critical CVE-2025-0001 in xz 5.6.0",
            "A backdoor.",
            "brew upgrade xz",
            "f fix  d dismiss",
        ] {
            assert!(text.contains(part), "{part:?} in:\n{text}");
        }
        let at = text
            .lines()
            .position(|line| line.contains("CVE-2024-3094 in xz"))
            .expect("the first row");
        let x = u16::try_from(
            text.lines()
                .nth(at)
                .expect("a row")
                .find("critical")
                .expect("x"),
        )
        .expect("narrow");
        let cell = &buffer[(x, u16::try_from(at).expect("short"))];
        assert_eq!(cell.fg, Color::Indexed(203), "critical in its colour");

        let selected = &buffer[(0, u16::try_from(at).expect("short"))];
        assert!(
            selected.modifier.contains(Modifier::REVERSED),
            "the first row is selected"
        );
        let next = &buffer[(0, u16::try_from(at + 1).expect("short"))];
        assert!(!next.modifier.contains(Modifier::REVERSED));

        let (plain_text, plain_buffer) = screen(&App::new(app.view, false), 120, 30);
        assert_eq!(plain_text, text, "the same text without colour");
        assert!(
            plain_buffer
                .content
                .iter()
                .all(|cell| cell.fg == Color::Reset),
            "no colour"
        );
    }

    #[test]
    fn escapes_in_findings_reach_no_cell() {
        let mut view = vigil_core::popover_view(Vec::new());
        let mut item = listed(
            "0000000000000001",
            "evil \u{1b}]52;c;aGk=\u{7} \u{1b}[2J \u{202e}title\u{9b}31m",
            true,
        );
        item.lead.explanation = "line\u{1b}[1Aup".to_owned();
        item.lead.commands = vec!["rm -rf /\u{1b}[8m hidden".to_owned()];
        view.items = vec![item];
        view.headline = "head\u{1b}[31m".to_owned();
        let mut app = App::new(view, true);
        app.say("said \u{1b}[5m");
        let (text, _) = screen(&app, 160, 40);
        for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\u{9b}'] {
            assert!(!text.contains(bad), "{bad:?} in:\n{text}");
        }
        assert!(text.contains("evil"), "{text}");
    }

    /// The target `key`, with `open` items and a Fix all when `fix_all`.
    fn target(key: &str, open: usize, fix_all: bool) -> vigil_core::TargetLine {
        vigil_core::TargetLine {
            key: key.to_owned(),
            label: key.trim_start_matches("server:").to_owned(),
            kind: vigil_core::TargetKind::Server,
            swept: Some("2026-11-05T11:00:00Z".parse().expect("a time")),
            checked: Some("12 components checked".to_owned()),
            counts: vigil_core::popover_view(Vec::new()).counts,
            open,
            to_confirm: Some("1 fix to confirm".to_owned()),
            dismissed: usize::from(fix_all) * 2,
            fix_all: fix_all.then(|| "Fix all 2".to_owned()),
            warning: Some("NVD for 3 products".to_owned()),
        }
    }

    #[test]
    fn a_target_shows_its_items_and_fixes_them_all_when_it_can() {
        let mut app = app(false);
        app.view.items[1].target_key = "server:web".to_owned();
        app.view.targets = vec![target("mac", 1, false), target("server:web", 2, true)];
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab);
        let (text, _) = screen(&app, 140, 30);
        for part in [
            "Targets (2)",
            "mac",
            "1 open",
            "last sweep",
            "12 components checked",
            "not fully checked: NVD for 3 products",
            "1 fix to confirm",
            "CVE-2024-3094 in xz 5.6.0",
        ] {
            assert!(text.contains(part), "{part:?} in:\n{text}");
        }
        assert!(
            !text.contains("CVE-2025-0001"),
            "another target's item:\n{text}"
        );
        assert!(!text.contains("dismissed"), "none dismissed here:\n{text}");
        assert_eq!(press(&mut app, KeyCode::Char('f')), Step::Stay);
        assert!(
            app.message
                .as_deref()
                .unwrap_or_default()
                .contains("one by one")
        );
        press(&mut app, KeyCode::Char('j'));
        let (text, _) = screen(&app, 140, 30);
        assert!(
            text.contains("Fix all 2: f runs them, asking first"),
            "{text}"
        );
        assert!(text.contains("2 dismissed"), "{text}");
        assert!(text.contains("CVE-2025-0001"), "{text}");
        assert_eq!(
            press(&mut app, KeyCode::Char('f')),
            Step::FixAll("server:web".to_owned())
        );
        press(&mut app, KeyCode::PageDown);
        assert_eq!(app.scroll, 10);
        press(&mut app, KeyCode::PageUp);
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.scroll, 0);
    }

    #[test]
    fn a_count_above_zero_is_in_its_colour() {
        let mut app = app(true);
        app.view.counts.critical = 2;
        let (text, buffer) = screen(&app, 120, 30);
        let head = text.lines().next().expect("the head");
        let colour_at = |word: &str| {
            let x = head.find(word).expect("in the head");
            buffer[(u16::try_from(head[..x].chars().count()).expect("narrow"), 0)].fg
        };
        assert_eq!(colour_at("critical 2"), Color::Indexed(203));
        assert_eq!(colour_at("high 0"), Color::Reset, "a zero stays plain");
    }

    /// Actions that only note what they were asked.
    #[derive(Default)]
    struct Noted(Vec<String>);

    impl Actions for Noted {
        fn view(&mut self) -> anyhow::Result<PopoverView> {
            self.0.push("view".to_owned());
            Ok(vigil_core::popover_view(Vec::new()))
        }

        fn dismiss(&mut self, key: FindingKey, reason: &str) -> anyhow::Result<String> {
            self.0.push(format!("dismiss {key} {reason}"));
            Ok("dismissed it".to_owned())
        }

        fn mark_fixed(&mut self, key: FindingKey, note: &str) -> anyhow::Result<String> {
            self.0.push(format!("mark {key} {note}"));
            anyhow::bail!("cannot \u{1b}[31m mark")
        }

        fn fix(&mut self, _: FindingKey) -> anyhow::Result<()> {
            unreachable!("not at a terminal")
        }

        fn fix_all(&mut self, _: &str) -> anyhow::Result<()> {
            unreachable!("not at a terminal")
        }
    }

    #[test]
    fn a_step_is_done_then_the_view_read_again_and_what_it_did_said() {
        let mut app = app(false);
        let mut noted = Noted::default();
        assert!(act(&mut app, &mut noted, Step::Stay).is_none());
        assert!(noted.0.is_empty(), "nothing done, nothing read");
        assert!(matches!(
            act(&mut app, &mut noted, Step::Quit),
            Some(Ok(()))
        ));

        assert!(
            act(
                &mut app,
                &mut noted,
                Step::Dismiss(key(1), "why".to_owned())
            )
            .is_none()
        );
        assert_eq!(noted.0, ["dismiss 0000000000000001 why", "view"]);
        assert_eq!(app.message.as_deref(), Some("dismissed it"));
        assert!(app.view.items.is_empty(), "the view read again");

        // As the key that asks for it does.
        app.message = None;
        assert!(act(&mut app, &mut noted, Step::Reload).is_none());
        assert_eq!(app.message, None, "a reload says nothing");
        let (text, _) = screen(&app, 120, 20);
        assert!(text.contains("q quit"), "{text}");

        assert!(
            act(
                &mut app,
                &mut noted,
                Step::MarkFixed(key(1), "n".to_owned())
            )
            .is_none()
        );
        let said = app.message.clone().unwrap_or_default();
        assert!(
            said.starts_with("error: cannot") && !said.contains('\u{1b}'),
            "{said:?}"
        );
    }

    #[test]
    fn reload_keeps_the_place_as_near_as_it_can() {
        let mut app = app(false);
        press(&mut app, KeyCode::Char('j'));
        app.scroll = 5;
        let mut fewer = vigil_core::popover_view(Vec::new());
        fewer.items = vec![listed("0000000000000001", "only", false)];
        app.reload(fewer);
        assert_eq!(app.selected, 0);
        assert_eq!(app.scroll, 0);
        app.reload(vigil_core::popover_view(Vec::new()));
        assert_eq!(app.selected, 0);
        let (text, _) = screen(&app, 100, 20);
        assert!(text.contains("Nothing is open."), "{text}");
    }
}
