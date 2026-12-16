//! What the commands show a person: the findings, the summary, one item in full, a plan, and
//! the fixes to confirm. Each lays out what the core works out, as the app's views do, into a
//! [`Styled`], which makes every piece safe before it adds colour.

use std::collections::BTreeSet;

use vigil_core::ApplyPlan;
use vigil_core::Batch;
use vigil_core::Decision;
use vigil_core::FindingKey;
use vigil_core::Fix;
use vigil_core::FixAllPlan;
use vigil_core::FixKind;
use vigil_core::FixPlan;
use vigil_core::FixState;
use vigil_core::Latest;
use vigil_core::Listed;
use vigil_core::Open;
use vigil_core::Plan;
use vigil_core::PlanView;
use vigil_core::PopoverView;
use vigil_core::ReportedFix;
use vigil_core::Severity;
use vigil_core::advisory_url;
use vigil_core::items;

use crate::style::Paint;
use crate::style::Styled;

/// The width `show` wraps prose to.
const WIDTH: usize = 88;

/// Each target's line, what could not be checked, its open items, those whose fix was
/// reported, and its confirmed fixes.
pub(crate) fn findings(s: &mut Styled, all: Vec<Latest>) {
    for mut target in all {
        let Some(swept) = target.swept else {
            s.paint(Paint::Heading, &target.target)
                .add(": no sweep with a verdict yet\n");
            gaps(s, &target);
            continue;
        };
        let dismissed = match target.dismissed {
            0 => String::new(),
            n => format!(", {n} dismissed"),
        };
        let fixed = match target.fixed.len() {
            0 => String::new(),
            n => format!(", {n} fixed"),
        };
        let listed = items(&target.target, std::mem::take(&mut target.open));
        let reported = match listed.reported.len() {
            0 => String::new(),
            1 => ", 1 fix reported".to_owned(),
            n => format!(", {n} fixes reported"),
        };
        s.paint(Paint::Heading, &target.target)
            .add(" (")
            .paint(Paint::Dim, &format!("swept {swept}"))
            .add(&format!(
                "): {} open{reported}{fixed}{dismissed}\n",
                listed.open.len()
            ));
        // Under the target's line and above its items, which may lack what the gap hides.
        gaps(s, &target);
        for item in &listed.open {
            self::item(s, item);
        }
        // Each one's lead says "fix reported", so it reads apart from the open ones above.
        for reported in &listed.reported {
            self::item(s, &reported.item);
        }
        for fixed in &target.fixed {
            s.add("  ")
                .paint(Paint::Done, "fixed")
                .add("    ")
                .paint(Paint::Command, &fixed.key.to_string())
                .add(&format!("  {}\n           ", fixed.title))
                .paint(Paint::Dim, &format!("at {}:", fixed.fixed_at))
                .add(&format!(" {}\n", fixed.summary));
        }
    }
}

/// What a target's newest sweep could not check, and what of its state could not be read.
fn gaps(s: &mut Styled, target: &Latest) {
    if let Some(failed) = target.unchecked.describe() {
        s.add("  ")
            .paint(Paint::Warning, "not fully checked:")
            .add(&format!(" {failed}\n"));
    }
    if let Some(problem) = &target.problem {
        s.add("  ")
            .paint(Paint::Warning, "could not read:")
            .add(&format!(" {problem}\n"));
    }
}

/// What an item's fix line starts with, so a fix Vigil cannot run reads as one.
fn fix_label(kind: FixKind) -> &'static str {
    match kind {
        FixKind::Run => "fix",
        FixKind::Manual => "manual fix",
        FixKind::NoRelease => "no fix released yet",
    }
}

/// A severity padded to the width of the longest, in its colour.
fn severity(s: &mut Styled, severity: Severity) {
    s.paint(Paint::of(severity), &format!("{severity:<8}"));
}

/// One item's lines: a finding or issue with its key, title and fix; or a component with its
/// worst severity, how many advisories, its one fix, and each finding's severity, key and
/// advisories.
pub(crate) fn item(s: &mut Styled, item: &Listed) {
    let lead = &item.lead;
    let fix = fix_label(lead.fix_kind);
    s.add("  ");
    if item.others.is_empty() {
        severity(s, lead.severity);
        s.add(" ")
            .paint(Paint::Command, &lead.key.to_string())
            .add(&format!("  {}", lead.title));
        exploited(s, lead.known_exploited);
        s.add("\n           ")
            .paint(Paint::Dim, &format!("{fix}:"))
            .add(&format!(" {}\n", lead.fix));
        if let Some(state) = &lead.fix_state {
            s.add("           ");
            fix_line(s, state);
        }
        return;
    }
    let count = item
        .advisory_count
        .as_deref()
        .expect("listed sets advisory_count whenever others is non-empty");
    let version = lead.version.as_deref().unwrap_or_default();
    severity(s, item.severity);
    s.add(" ")
        .paint(Paint::Heading, &item.name)
        .add(&format!(" {version}, {}: {count}", lead.place));
    exploited(s, item.known_exploited);
    s.add("\n           ")
        .paint(Paint::Dim, &format!("{fix}:"))
        .add(&format!(" {}\n", lead.fix));
    for finding in item.findings() {
        s.add("           ");
        severity(s, finding.severity);
        s.add(" ")
            .paint(Paint::Command, &finding.key.to_string())
            .add(&format!("  {}\n", finding.advisories.join(", ")));
        if let Some(state) = &finding.fix_state {
            s.add("                    ");
            fix_line(s, state);
        }
    }
}

/// "  exploited in the wild" after an item's line, when it is.
fn exploited(s: &mut Styled, exploited: bool) {
    if exploited {
        s.add("  ").paint(Paint::Exploited, "exploited in the wild");
    }
}

/// What a fix of an open finding came to, one line.
fn fix_line(s: &mut Styled, state: &FixState) {
    let (paint, text) = match state {
        FixState::Reported {
            pull_request: Some(url),
            ..
        } => (Paint::Command, format!("pull request open: {url}")),
        FixState::Reported { at, .. } => (
            Paint::Command,
            format!("fix reported at {at}; the next sweep checks it"),
        ),
        FixState::NotHeld { at } => (Paint::Warning, format!("still found after a fix at {at}")),
    };
    s.paint(paint, &text).add("\n");
}

/// The app's main view in a few lines: the headline, open items by severity, each target, and
/// a plan ready to apply.
pub(crate) fn status(s: &mut Styled, view: &PopoverView, plan: Option<&PlanView>) {
    s.paint(Paint::Heading, &view.headline).add("\n");
    let counts = &view.counts;
    if counts.critical + counts.high + counts.medium + counts.low > 0 {
        for (n, (severity, count)) in [
            (Severity::Critical, counts.critical),
            (Severity::High, counts.high),
            (Severity::Medium, counts.medium),
            (Severity::Low, counts.low),
        ]
        .into_iter()
        .enumerate()
        {
            if n > 0 {
                s.add(", ");
            }
            let text = format!("{severity} {count}");
            if count > 0 {
                s.paint(Paint::of(severity), &text);
            } else {
                s.add(&text);
            }
        }
        if view.exploited > 0 {
            s.add("; ").paint(
                Paint::Exploited,
                &format!("{} exploited in the wild", view.exploited),
            );
        }
        s.add("\n");
    }
    match (view.last_swept, &view.first_sweep_hint) {
        (Some(at), _) => {
            s.paint(Paint::Dim, &format!("last sweep: {at}")).add("\n");
        }
        (None, Some(hint)) => {
            s.paint(Paint::Dim, hint).add("\n");
        }
        (None, None) => {}
    }
    s.add("\n")
        .paint(Paint::Heading, &format!("{}:", view.target_count))
        .add("\n");
    for target in &view.targets {
        s.add(&format!("  {}: {} open", target.label, target.open));
        if let Some(to_confirm) = &target.to_confirm {
            s.add(", ").paint(Paint::Command, to_confirm);
        }
        if target.dismissed > 0 {
            s.add(&format!(", {} dismissed", target.dismissed));
        }
        match target.swept {
            Some(at) => s.add(" ").paint(Paint::Dim, &format!("(swept {at})")),
            None => s.add(" ").paint(Paint::Dim, "(not swept yet)"),
        };
        s.add("\n");
        if let Some(warning) = &target.warning {
            s.add("    ")
                .paint(Paint::Warning, "not fully checked:")
                .add(&format!(" {warning}\n"));
        }
    }
    if let Some(plan) = plan {
        if plan.stale {
            s.add("\n")
                .paint(
                    Paint::Warning,
                    "The plan is out of date: a target was swept since.",
                )
                .add(" Run ")
                .paint(Paint::Command, "`vigil review`")
                .add(" again.\n");
        } else {
            s.add("\n")
                .paint(Paint::Heading, "Plan ready:")
                .add(&format!(
                    " {} (fix {}, dismiss {}, leave {}). ",
                    plan.summary, plan.fix, plan.dismiss, plan.leave
                ))
                .paint(Paint::Command, "`vigil apply`")
                .add(" shows it.\n");
        }
    }
}

/// The plan: its summary, then the items to fix, to dismiss and to leave, each with its target,
/// severity, reason and key.
pub(crate) fn plan(s: &mut Styled, plan: &Plan) {
    s.paint(Paint::Heading, &plan.summary).add("\n");
    for (decision, heading) in [
        (Decision::Fix, "Fix"),
        (Decision::Dismiss, "Dismiss"),
        (Decision::Leave, "Leave for you"),
    ] {
        let items: Vec<_> = plan.with(decision).collect();
        if items.is_empty() {
            continue;
        }
        s.add("\n")
            .paint(Paint::Heading, &format!("{heading} ({}):", items.len()))
            .add("\n");
        for item in items {
            s.add(&format!("  {} on {} (", item.name, item.target))
                .paint(Paint::of(item.severity), &item.severity.to_string());
            if item.known_exploited {
                s.add(", ").paint(Paint::Exploited, "exploited");
            }
            s.add(") [")
                .paint(Paint::Command, &item.key.to_string())
                .add(&format!("]\n    {}\n", item.reason));
            if decision == Decision::Fix {
                s.add("    ")
                    .paint(Paint::Dim, "fix:")
                    .add(&format!(" {}\n", item.fix));
            }
        }
    }
}

/// What applying `plan` does, as `apply` would carry it out: the dismissals with their
/// reasons, each fix run with its destination, agent and exact commands, and the items left
/// alone.
pub(crate) fn apply(s: &mut Styled, plan: &Plan, apply: &ApplyPlan, skip: &BTreeSet<FindingKey>) {
    s.paint(
        Paint::Heading,
        &format!(
            "The plan of the review at {} by {}:",
            plan.reviewed, plan.agent
        ),
    )
    .add(&format!(" {}\n", plan.summary));
    if !apply.dismissals().is_empty() {
        s.add("\n")
            .paint(
                Paint::Heading,
                &format!("Dismiss {}:", apply.dismissals().len()),
            )
            .add("\n");
        for item in apply.dismissals() {
            s.add(&format!("  {} on {} [", item.name, item.target))
                .paint(Paint::Command, &item.key.to_string())
                .add(&format!("]: {}\n", item.reason));
        }
    }
    for batch in apply.batches() {
        match batch {
            Batch::All(plan) => {
                s.add("\n").paint(
                    Paint::Heading,
                    &format!(
                        "Fix {} on {}, with {}, in order, in one run:",
                        plan.items().len(),
                        plan.destination(),
                        plan.agent_and_model()
                    ),
                );
                s.add("\n");
                numbered(s, plan);
            }
            Batch::One(plan) => {
                s.add("\n").paint(
                    Paint::Heading,
                    &format!(
                        "Fix {} on {}, with {}:",
                        plan.key(),
                        plan.destination(),
                        plan.agent_and_model()
                    ),
                );
                s.add(" ");
                fix(s, plan.fix());
                notes(s, &plan.notes());
            }
        }
    }
    let left: Vec<_> = plan
        .with(Decision::Leave)
        .chain(plan.items.iter().filter(|i| skip.contains(&i.key)))
        .collect();
    if !left.is_empty() {
        s.add("\n")
            .paint(Paint::Heading, &format!("Not touched ({}):", left.len()))
            .add("\n");
        for item in left {
            let why = if skip.contains(&item.key) {
                "left out"
            } else {
                &item.reason
            };
            s.add(&format!("  {} on {} [", item.name, item.target))
                .paint(Paint::Command, &item.key.to_string())
                .add(&format!("]: {why}\n"));
        }
    }
}

/// A fix-all run's items, numbered, each with its fix, then the run's notes.
fn numbered(s: &mut Styled, plan: &FixAllPlan) {
    for (n, item) in plan.items().iter().enumerate() {
        s.add(&format!("{}. {} (", n + 1, item.name()))
            .paint(Paint::Command, &item.key().to_string())
            .add("): ");
        fix(s, item.fix());
    }
    notes(s, &plan.notes());
}

/// A fix run's notes, a line each.
fn notes(s: &mut Styled, notes: &[String]) {
    for note in notes {
        s.paint(Paint::Dim, note).add("\n");
    }
}

/// `fix`'s summary on one line, then a line per step and per command. The summary may hold line
/// breaks (sweep prose allows them); one line here, so it cannot pass for a command line in what
/// the user confirms.
pub(crate) fn fix(s: &mut Styled, fix: &Fix) {
    s.add(&fix.summary.split_whitespace().collect::<Vec<_>>().join(" "))
        .add("\n");
    for step in &fix.steps {
        s.add(&format!("  - {step}\n"));
    }
    for command in &fix.commands {
        s.add("  ")
            .paint(Paint::Dim, "$")
            .add(" ")
            .paint(Paint::Command, command)
            .add("\n");
    }
}

/// What `vigil fix <key>` runs: where, found by which sweep, and the fix.
pub(crate) fn fix_one(s: &mut Styled, plan: &FixPlan) {
    s.paint(
        Paint::Heading,
        &format!("Fix {} on {}", plan.key(), plan.destination()),
    )
    .add(&format!(" (found by the sweep of {}): ", plan.found()));
    fix(s, plan.fix());
    notes(s, &plan.notes());
}

/// What `vigil fix all <target>` runs: every item's fix, in order, in one run.
pub(crate) fn fix_all(s: &mut Styled, plan: &FixAllPlan) {
    s.paint(
        Paint::Heading,
        &format!(
            "Fix all {} on {}",
            plan.items().len(),
            plan.destination()
        ),
    )
    .add(&format!(
        " (found by the sweep of {}), in order, in one run:\n",
        plan.found()
    ));
    numbered(s, plan);
}

/// One item in full, as the app's details and the HTML report show it: what it is and where,
/// why it matters, the evidence, its advisories with their pages, and the fix with its exact
/// commands. A component shows its one fix, then each of its advisories.
pub(crate) fn show(s: &mut Styled, item: &Listed, reported: Option<&ReportedFix>) {
    let lead = &item.lead;
    severity_tag(s, item.severity);
    s.add(" ").paint(Paint::Heading, &item.name);
    if let Some(version) = &lead.version {
        s.add(" ").add(version);
    }
    if let Some(count) = &item.advisory_count {
        s.add(", ").add(count);
    }
    exploited(s, item.known_exploited);
    s.add("\n");
    let place = if lead.place.is_empty() {
        item.target.clone()
    } else {
        format!("{} · {}", item.target, lead.place)
    };
    s.paint(Paint::Dim, &place).add("\n");
    if let Some(reported) = reported {
        s.add("\n")
            .paint(
                Paint::Command,
                &format!("Fix reported ({}) at {}:", reported.status, reported.fixed_at),
            )
            .add(" ")
            .wrapped(&reported.summary, 2, WIDTH)
            .add("\n")
            .paint(Paint::Dim, "The next sweep checks it.")
            .add("\n");
    }
    if item.others.is_empty() {
        s.add("\n");
        finding(s, lead);
        s.add("\n");
        fix_part(s, lead);
    } else {
        s.add("\n");
        row(s, "First seen", &seen(item.first_seen, item.new, true));
        s.add("\n");
        fix_part(s, lead);
        if let Some(scope) = &item.fix_scope {
            s.wrapped(scope, 0, WIDTH).add("\n");
        }
        for open in item.findings() {
            s.add("\n");
            severity_tag(s, open.severity);
            s.add(" ").add(&open.advisories.join(", "));
            exploited(s, open.known_exploited);
            s.add("\n");
            finding(s, open);
            if open.fix != lead.fix && !open.fix.is_empty() {
                s.paint(Paint::Dim, "Its own fix:")
                    .add(" ")
                    .wrapped(&open.fix, 2, WIDTH)
                    .add("\n");
            }
        }
    }
    if reported.is_none() && lead.fix_kind == FixKind::Run {
        s.add("\n")
            .paint(Paint::Dim, "Run it with")
            .add(" ")
            .paint(Paint::Command, &format!("vigil fix {}", lead.key))
            .add("\n");
    }
}

/// `severity` in capitals, in its colour: the line an item or advisory starts with.
fn severity_tag(s: &mut Styled, severity: Severity) {
    s.paint(Paint::of(severity), &severity.to_string().to_uppercase());
}

/// A finding's explanation, its rows, and its evidence.
fn finding(s: &mut Styled, open: &Open) {
    let mut why = open.explanation.clone();
    if open.known_exploited {
        why.push_str(" CISA lists it in its Known Exploited Vulnerabilities catalog.");
    }
    if !why.trim().is_empty() {
        s.wrapped(why.trim(), 0, WIDTH).add("\n\n");
    }
    if open.advisories.is_empty() {
        row(s, "Subject", &open.title);
    } else {
        let label = if open.advisories.len() == 1 {
            "Advisory"
        } else {
            "Advisories"
        };
        for (n, id) in open.advisories.iter().enumerate() {
            let label = if n == 0 { label } else { "" };
            s.paint(Paint::Dim, &format!("{label:<12}")).add(id);
            if let Some(url) = advisory_url(id) {
                s.add("  ").paint(Paint::Command, &url);
            }
            s.add("\n");
        }
    }
    if let Some(confidence) = open.confidence {
        row(s, "Confidence", &confidence.to_string());
    }
    row(s, "First seen", &seen(open.first_seen, open.new, false));
    if let Some(state) = &open.fix_state {
        s.paint(Paint::Dim, &format!("{:<12}", "Fix status"));
        fix_line(s, state);
    }
    s.paint(Paint::Dim, &format!("{:<12}", "Key"))
        .paint(Paint::Command, &open.key.to_string())
        .add("\n");
    if !open.evidence.trim().is_empty() {
        s.add("\n").paint(Paint::Heading, "Evidence").add("\n");
        for line in open.evidence.trim_end().lines() {
            s.add("  ").add(line).add("\n");
        }
    }
}

/// A label and its value, the labels lined up.
fn row(s: &mut Styled, label: &str, value: &str) {
    s.paint(Paint::Dim, &format!("{label:<12}"))
        .add(value)
        .add("\n");
}

/// When a sweep first found it, and whether that was the newest sweep. For a component,
/// `new` may come from a later finding than the date, so the note does not mark the date.
fn seen(first_seen: Option<vigil_core::Timestamp>, new: bool, component: bool) -> String {
    let seen = first_seen.map_or("not recorded".to_owned(), |at| at.to_string());
    match (new, component) {
        (false, _) => seen,
        (true, false) => format!("{seen} (new in the last sweep)"),
        (true, true) => format!("{seen} (an advisory is new in the last sweep)"),
    }
}

/// The fix: what kind, its summary, its steps, and each exact command.
fn fix_part(s: &mut Styled, open: &Open) {
    if open.fix.is_empty() && open.steps.is_empty() && open.commands.is_empty() {
        return;
    }
    let label = match open.fix_kind {
        FixKind::Run => "Fix",
        FixKind::Manual => "Manual fix",
        FixKind::NoRelease => "No fix released yet",
    };
    s.paint(Paint::Heading, label).add("\n");
    if !open.fix.is_empty() {
        s.add("  ").wrapped(&open.fix, 2, WIDTH).add("\n");
    }
    for (n, step) in open.steps.iter().enumerate() {
        s.add(&format!("  {}. ", n + 1))
            .wrapped(step, 5, WIDTH)
            .add("\n");
    }
    for command in &open.commands {
        s.add("  ")
            .paint(Paint::Dim, "$")
            .add(" ")
            .paint(Paint::Command, command)
            .add("\n");
    }
}
