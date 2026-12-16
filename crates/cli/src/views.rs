//! What the commands show a person: the findings, the summary, one item in full, a plan, and
//! the fixes to confirm. Each lays out what the core works out, as the app's views do, into a
//! [`Styled`], which makes every piece safe before it adds colour.

use std::collections::BTreeSet;

use vigil_core::ApplyPlan;
use vigil_core::Batch;
use vigil_core::Decision;
use vigil_core::FindingKey;
use vigil_core::FirstFix;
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
use vigil_core::TargetLine;
use vigil_core::advisory_url;
use vigil_core::first_fix;
use vigil_core::items;
use vigil_core::nothing_open;
use vigil_core::plural;
use vigil_core::report_time;

use crate::style::Paint;
use crate::style::Styled;
use crate::style::one;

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
                .add(&format!("  {}\n           ", one(&fixed.title)))
                .paint(Paint::Dim, &format!("at {}:", fixed.fixed_at))
                .add(&format!(" {}\n", one(&fixed.summary)));
        }
    }
}

/// What a target's newest sweep could not check, and what of its state could not be read.
fn gaps(s: &mut Styled, target: &Latest) {
    if let Some(failed) = target.unchecked.describe() {
        s.add("  ")
            .paint(Paint::Warning, "not fully checked:")
            .add(&format!(" {}\n", one(&failed)));
    }
    if let Some(problem) = &target.problem {
        s.add("  ")
            .paint(Paint::Warning, "could not read:")
            .add(&format!(" {}\n", one(problem)));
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
            .add(&format!("  {}", one(&lead.title)));
        exploited(s, lead.known_exploited);
        s.add("\n           ")
            .paint(Paint::Dim, &format!("{fix}:"))
            .add(&format!(" {}\n", one(&lead.fix)));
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
    s.add(" ").paint(Paint::Heading, &item.name).add(&format!(
        " {}, {}: {}",
        one(version),
        one(&lead.place),
        one(count)
    ));
    exploited(s, item.known_exploited);
    s.add("\n           ")
        .paint(Paint::Dim, &format!("{fix}:"))
        .add(&format!(" {}\n", one(&lead.fix)));
    for finding in item.findings() {
        s.add("           ");
        severity(s, finding.severity);
        s.add(" ")
            .paint(Paint::Command, &finding.key.to_string())
            .add(&format!("  {}\n", one(&finding.advisories.join(", "))));
        if let Some(state) = &finding.fix_state {
            s.add("                    ");
            fix_line(s, state);
        }
    }
}

/// One target in full: what its newest sweep checked and when, what may be missing, what waits,
/// and each of its open `items`.
pub(crate) fn target(s: &mut Styled, target: &TargetLine, items: &[&Listed]) {
    s.paint(Paint::Heading, &target.label).add("\n");
    let swept = target.swept.map_or_else(
        || "never swept".to_owned(),
        |at| format!("last sweep {}", report_time(at)),
    );
    s.paint(Paint::Dim, &swept);
    if let Some(checked) = &target.checked {
        s.paint(Paint::Dim, &format!(", {checked}"));
    }
    s.add("\n");
    if let Some(warning) = &target.warning {
        s.paint(Paint::Warning, "not fully checked:")
            .add(&format!(" {}\n", one(warning)));
    }
    if let Some(waiting) = &target.to_confirm {
        s.add(&format!("{}\n", one(waiting)));
    }
    if target.dismissed > 0 {
        s.paint(Paint::Dim, &format!("{} dismissed", target.dismissed))
            .add("\n");
    }
    if let Some(all) = &target.fix_all {
        s.paint(Paint::Command, &format!("{all}: f runs them, asking first"))
            .add("\n");
    }
    s.add("\n");
    if items.is_empty() {
        s.add("Nothing is open.\n");
    }
    for listed in items {
        item(s, listed);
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
        s.add(&format!("  {}: {} open", one(&target.label), target.open));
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
                .add(&format!(" {}\n", one(warning)));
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
                    one(&plan.summary),
                    plan.fix,
                    plan.dismiss,
                    plan.leave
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
            s.add(&format!("  {} on {} (", one(&item.name), one(&item.target)))
                .paint(Paint::of(item.severity), &item.severity.to_string());
            if item.known_exploited {
                s.add(", ").paint(Paint::Exploited, "exploited");
            }
            s.add(") [")
                .paint(Paint::Command, &item.key.to_string())
                .add(&format!("]\n    {}\n", one(&item.reason)));
            if decision == Decision::Fix {
                s.add("    ")
                    .paint(Paint::Dim, "fix:")
                    .add(&format!(" {}\n", one(&item.fix)));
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
    .add(&format!(" {}\n", one(&plan.summary)));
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
                .add(&format!("]: {}\n", one(&item.reason)));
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
                .add(&format!("]: {}\n", one(why)));
        }
    }
}

/// A fix-all run's items, numbered, each with its fix, then the run's notes.
fn numbered(s: &mut Styled, plan: &FixAllPlan) {
    for (n, item) in plan.items().iter().enumerate() {
        s.add(&format!("{}. {} (", n + 1, one(item.name())))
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
        s.add(&format!("  - {}\n", one(step)));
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
        &format!("Fix all {} on {}", plan.items().len(), plan.destination()),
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
        s.add(" ").add(&one(version));
    }
    if let Some(count) = &item.advisory_count {
        s.add(", ").add(&one(count));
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
            .paint(Paint::Command, &reported.status)
            .add(" ")
            .paint(Paint::Dim, &format!("(reported at {})", reported.fixed_at))
            .add("\n  ")
            .wrapped(&reported.summary, 2, WIDTH)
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
            s.add(" ").add(&one(&open.advisories.join(", ")));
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
            s.paint(Paint::Dim, &format!("{label:<12}")).add(&one(id));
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
        .add(&one(value))
        .add("\n");
}

/// When a sweep first found it, and whether that was the newest sweep. For a component,
/// `new` may come from a later finding than the date, so the note does not mark the date.
fn seen(first_seen: Option<impl std::fmt::Display>, new: bool, component: bool) -> String {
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

/// What `report.html` holds, for the terminal: the headline and key numbers, what could not
/// be checked, what attackers are using now and what to run first, every open item in full
/// (those that need you first), the targets, and the fixes reported and confirmed. `generated`
/// is when, as the report writes times; `components` how many the sweeps checked.
pub(crate) fn report(s: &mut Styled, view: &PopoverView, components: usize, generated: &str) {
    report_head(s, view, components, generated);
    exploited_callout(s, view);
    if let Some(text) = nothing_open(view) {
        s.add("\n").wrapped(&text, 0, WIDTH).add("\n");
    }
    let (need, lower): (Vec<&Listed>, Vec<&Listed>) =
        view.items.iter().partition(|item| item.needs_you);
    for (title, group) in [("Needs you", need), ("Lower", lower)] {
        if group.is_empty() {
            continue;
        }
        section(s, &format!("{title} ({})", group.len()));
        for (n, item) in group.into_iter().enumerate() {
            if n > 0 {
                s.paint(Paint::Dim, &"·".repeat(WIDTH.min(40))).add("\n\n");
            }
            show(s, item, None);
            s.add("\n");
        }
    }
    targets(s, view);
    fixes(s, view);
    s.add("\n")
        .paint(
            Paint::Dim,
            "Sources: OSV.dev (with the GitHub Advisory Database), NVD and the CISA KEV catalog,",
        )
        .add("\n")
        .paint(Paint::Dim, "as of each target's sweep.");
    s.add("\n");
}

/// The report's head: when it was made, the headline, what was checked, the key numbers, and
/// what could not be checked.
fn report_head(s: &mut Styled, view: &PopoverView, components: usize, generated: &str) {
    s.paint(Paint::Heading, "Vigil report")
        .add("  ")
        .paint(Paint::Dim, &format!("generated {generated}"))
        .add("\n\n")
        .paint(Paint::Heading, &view.headline)
        .add("\n");
    let sub = match &view.first_sweep_hint {
        Some(hint) => hint.clone(),
        None => format!(
            "{} · {} checked",
            view.target_count,
            plural(components, "component")
        ),
    };
    s.paint(Paint::Dim, &sub).add("\n");
    if let Some(at) = view.last_swept {
        s.paint(Paint::Dim, &format!("last sweep {}", report_time(at)))
            .add("\n");
    }
    s.add("\n");
    for (n, (count, label, hot)) in [
        (view.needs_you, "need you", true),
        (view.exploited, "exploited in the wild", true),
        (view.items.len(), "open in all", false),
        (view.fixed.len(), "fixed in 30 days", false),
        (view.dismissed, "dismissed", false),
    ]
    .into_iter()
    .enumerate()
    {
        if n > 0 {
            s.paint(Paint::Dim, " · ");
        }
        let paint = if hot && count > 0 {
            Paint::Exploited
        } else {
            Paint::Heading
        };
        s.paint(paint, &count.to_string()).add(&format!(" {label}"));
    }
    s.add("\n");
    if let Some(warning) = &view.warning {
        s.add("\n")
            .paint(Paint::Warning, "Not fully checked.")
            .add(" ")
            .wrapped(warning, 0, WIDTH)
            .add("\n");
    }
}

/// The fixes the agent reported, which the next sweep confirms, and those a sweep confirmed in
/// the last 30 days.
fn fixes(s: &mut Styled, view: &PopoverView) {
    if let Some(first) = view.reported.first() {
        // Every one's status is the same line, so it heads the list once.
        section(s, &first.status);
        for reported in &view.reported {
            let mut name = reported.item.name.clone();
            if let Some(version) = &reported.item.lead.version {
                name.push_str(&format!(" {version}"));
            }
            if let Some(count) = &reported.item.advisory_count {
                name.push_str(&format!(" · {count}"));
            }
            s.add("  ")
                .paint(Paint::Heading, &name)
                .add(" ")
                .paint(
                    Paint::Dim,
                    &format!(
                        "on {}, {}",
                        reported.item.target,
                        report_time(reported.fixed_at)
                    ),
                )
                .add("\n    ")
                .wrapped(&reported.summary, 4, WIDTH)
                .add("\n");
        }
    }
    if !view.fixed.is_empty() {
        section(s, "Fixed in the last 30 days");
        for fixed in &view.fixed {
            s.add("  ")
                .paint(Paint::Done, &fixed.fixed.title)
                .add(" ")
                .paint(
                    Paint::Dim,
                    &format!("on {}, {}", fixed.target, report_time(fixed.fixed.fixed_at)),
                )
                .add("\n    ")
                .wrapped(&fixed.fixed.summary, 4, WIDTH)
                .add("\n");
            if let Some(url) = &fixed.fixed.pull_request {
                s.add("    ").paint(Paint::Command, url).add("\n");
            }
        }
    }
}

/// A section's heading, after a blank line, with a rule under it.
fn section(s: &mut Styled, title: &str) {
    let rule = "─".repeat(one(title).chars().count());
    s.add("\n")
        .paint(Paint::Heading, title)
        .add("\n")
        .paint(Paint::Dim, &rule)
        .add("\n\n");
}

/// A line per item exploited in the wild: its advisories that are, and what to run first.
fn exploited_callout(s: &mut Styled, view: &PopoverView) {
    for item in view.items.iter().filter(|item| item.known_exploited) {
        let mut name = item.name.clone();
        if let Some(version) = &item.lead.version {
            name.push_str(&format!(" {version}"));
        }
        let advisories: Vec<&str> = item
            .findings()
            .filter(|f| f.known_exploited)
            .flat_map(|f| f.advisories.iter().map(String::as_str))
            .collect();
        s.add("\n")
            .paint(Paint::Exploited, "Exploited")
            .add(" ")
            .paint(Paint::Heading, &format!("{name} on {}", item.target))
            .add(&format!(
                " is affected by {}, which attackers are using now.",
                one(&advisories.join(", "))
            ));
        match first_fix(&item.lead) {
            Some(FirstFix::NotReleased(until)) => {
                s.add(&format!(
                    " No fix is released yet; until then: {}.",
                    one(until)
                ));
            }
            Some(FirstFix::Command(command)) => {
                s.add(" Fix it first: ").paint(Paint::Command, command);
            }
            Some(FirstFix::Summary(summary)) => {
                s.add(&format!(" Fix it first: {}.", one(summary)));
            }
            None => {}
        }
        s.add("\n");
    }
}

/// The targets as a table: what each checked, its open items by severity, its dismissed
/// ones, and when it was swept.
fn targets(s: &mut Styled, view: &PopoverView) {
    section(s, "Targets");
    let head = [
        "Target",
        "Checked",
        "Open",
        "Critical",
        "High",
        "Medium",
        "Low",
        "Dismissed",
        "Swept",
    ];
    let rows: Vec<[String; 9]> = view
        .targets
        .iter()
        .map(|t| {
            [
                one(&t.label),
                one(t.checked.as_deref().unwrap_or("not swept yet")),
                t.open.to_string(),
                t.counts.critical.to_string(),
                t.counts.high.to_string(),
                t.counts.medium.to_string(),
                t.counts.low.to_string(),
                t.dismissed.to_string(),
                t.swept.map_or("never".to_owned(), report_time),
            ]
        })
        .collect();
    let mut widths = head.map(|h| h.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    // Numbers line up on the right, as in the report's table.
    let right = |column: usize| (2..8).contains(&column);
    let cell = |column: usize, text: &str| {
        let width = widths[column];
        if column + 1 == head.len() {
            text.to_owned()
        } else if right(column) {
            format!("{text:>width$}  ")
        } else {
            format!("{text:<width$}  ")
        }
    };
    s.add("  ");
    for (column, title) in head.iter().enumerate() {
        s.paint(Paint::Dim, &cell(column, title));
    }
    s.add("\n");
    for row in &rows {
        s.add("  ");
        for (column, text) in row.iter().enumerate() {
            let text = cell(column, text);
            match column {
                0 => s.paint(Paint::Heading, &text),
                3 if row[3] != "0" => s.paint(Paint::Critical, &text),
                4 if row[4] != "0" => s.paint(Paint::High, &text),
                5 if row[5] != "0" => s.paint(Paint::Medium, &text),
                6 if row[6] != "0" => s.paint(Paint::Low, &text),
                _ => s.add(&text),
            };
        }
        s.add("\n");
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::Fixed;

    use super::*;

    /// What `view` lays out, without colour.
    fn plain(view: impl FnOnce(&mut Styled)) -> String {
        let mut styled = Styled::new(false);
        view(&mut styled);
        styled.into_string()
    }

    /// The fix line of `state`, without its line break.
    fn line(state: &FixState) -> String {
        plain(|s| fix_line(s, state)).trim_end().to_owned()
    }

    #[test]
    fn status_counts_any_severity_and_says_what_is_exploited() {
        let mut view = vigil_core::popover_view(Vec::new());
        assert!(!plain(|s| status(s, &view, None)).contains("critical"));
        for (critical, high, medium, low) in
            [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)]
        {
            view.counts.critical = critical;
            view.counts.high = high;
            view.counts.medium = medium;
            view.counts.low = low;
            let text = plain(|s| status(s, &view, None));
            assert!(
                text.contains(&format!(
                    "critical {critical}, high {high}, medium {medium}, low {low}\n"
                )),
                "{text}"
            );
        }
        view.exploited = 2;
        assert!(plain(|s| status(s, &view, None)).contains("low 1; 2 exploited in the wild\n"));
    }

    #[test]
    fn findings_mark_a_reported_fix_and_lists_confirmed_ones() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let key: FindingKey = "0000000000000001".parse().unwrap();
        let open = Open {
            key,
            severity: Severity::High,
            title: "curl is old".to_owned(),
            name: "curl".to_owned(),
            version: Some("8.0.0".to_owned()),
            component: None,
            advisories: Vec::new(),
            place: String::new(),
            known_exploited: false,
            confidence: None,
            evidence: String::new(),
            explanation: String::new(),
            fix: "upgrade curl".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade curl".to_owned()],
            fix_kind: FixKind::Run,
            first_seen: None,
            new: false,
            fix_state: Some(FixState::Reported {
                at,
                summary: "upgraded".to_owned(),
                pull_request: None,
            }),
        };
        let fixed = Fixed {
            key: "0000000000000002".parse().unwrap(),
            title: "zlib is old".to_owned(),
            fixed_at: at,
            summary: "upgraded zlib".to_owned(),
            pull_request: None,
        };
        let latest = Latest {
            target: "mac".to_owned(),
            swept: Some(at),
            components: 3,
            open: vec![open],
            fixed: vec![fixed],
            dismissed: 0,
            unchecked: vigil_core::Unchecked::default(),
            problem: None,
        };
        let text = plain(|s| findings(s, vec![latest]));
        assert!(
            text.contains("mac (swept 2026-11-05T11:00:00Z): 0 open, 1 fix reported, 1 fixed"),
            "a reported fix is not open: {text}"
        );
        assert!(
            text.contains("high     0000000000000001  curl is old"),
            "{text}"
        );
        assert!(
            text.contains("fix reported at 2026-11-05T11:00:00Z"),
            "{text}"
        );
        assert!(
            text.contains("fixed    0000000000000002  zlib is old"),
            "{text}"
        );
    }

    #[test]
    fn a_component_with_several_findings_shows_its_fix_once_and_each_key() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let finding = |key: &str, severity, advisory: &str| Open {
            key: key.parse().unwrap(),
            severity,
            title: format!("{advisory} in ffmpeg 8.1.2, Homebrew formula ffmpeg"),
            name: "ffmpeg".to_owned(),
            version: Some("8.1.2".to_owned()),
            component: None,
            advisories: vec![advisory.to_owned()],
            place: "Homebrew formula ffmpeg".to_owned(),
            known_exploited: false,
            confidence: None,
            evidence: String::new(),
            explanation: String::new(),
            fix: "Upgrade ffmpeg.".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade ffmpeg".to_owned()],
            fix_kind: FixKind::Run,
            first_seen: None,
            new: false,
            fix_state: None,
        };
        let mut lead = finding("0000000000000001", Severity::Critical, "CVE-1");
        lead.fix_state = Some(FixState::NotHeld { at });
        let item = Listed {
            id: "00000000000000ff".to_owned(),
            target: "This Mac".to_owned(),
            target_key: "mac".to_owned(),
            name: "ffmpeg".to_owned(),
            lead,
            others: vec![finding("0000000000000002", Severity::Low, "CVE-2")],
            severity: Severity::Critical,
            known_exploited: false,
            needs_you: true,
            first_seen: None,
            new: false,
            advisory_count: Some("2 advisories".to_owned()),
            fix_scope: None,
            pending_fix: None,
        };
        assert_eq!(
            plain(|s| super::item(s, &item)),
            "  critical ffmpeg 8.1.2, Homebrew formula ffmpeg: 2 advisories\n\
             \x20          fix: Upgrade ffmpeg.\n\
             \x20          critical 0000000000000001  CVE-1\n\
             \x20                   still found after a fix at 2026-11-05T11:00:00Z\n\
             \x20          low      0000000000000002  CVE-2\n"
        );

        // In full: the one fix, then each advisory with its own state; the lead's key runs it.
        let full = plain(|s| show(s, &item, None));
        for part in [
            "CRITICAL ffmpeg 8.1.2, 2 advisories\nThis Mac · Homebrew formula ffmpeg\n",
            "\nFix\n  Upgrade ffmpeg.\n  $ brew upgrade ffmpeg\n",
            "\nCRITICAL CVE-1\n",
            "Advisory    CVE-1  https://osv.dev/vulnerability/CVE-1\n",
            "Fix status  still found after a fix at 2026-11-05T11:00:00Z\n",
            "\nLOW CVE-2\n",
            "Key         0000000000000002\n",
            "Run it with vigil fix 0000000000000001\n",
        ] {
            assert!(full.contains(part), "{part:?} in:\n{full}");
        }
        assert!(
            !full.contains("Its own fix"),
            "the same fix shows once: {full}"
        );
    }

    #[test]
    fn a_fix_vigil_cannot_run_says_so_on_its_line() {
        let item = |fix_kind| {
            let lead = Open {
                key: "0000000000000001".parse().unwrap(),
                severity: Severity::High,
                title: "CVE-1 in sqlite 3.54.1".to_owned(),
                name: "sqlite".to_owned(),
                version: Some("3.54.1".to_owned()),
                component: None,
                advisories: vec!["CVE-1".to_owned()],
                place: String::new(),
                known_exploited: false,
                confidence: None,
                evidence: String::new(),
                explanation: String::new(),
                fix: "Do not recover untrusted databases.".to_owned(),
                steps: Vec::new(),
                commands: Vec::new(),
                fix_kind,
                first_seen: None,
                new: false,
                fix_state: None,
            };
            Listed {
                id: "0000000000000001".to_owned(),
                target: "This Mac".to_owned(),
                target_key: "mac".to_owned(),
                name: "sqlite".to_owned(),
                lead,
                others: Vec::new(),
                severity: Severity::High,
                known_exploited: false,
                needs_you: true,
                first_seen: None,
                new: false,
                advisory_count: None,
                fix_scope: None,
                pending_fix: None,
            }
        };
        let second = |kind| {
            plain(|s| super::item(s, &item(kind)))
                .lines()
                .nth(1)
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            second(FixKind::NoRelease),
            "           no fix released yet: Do not recover untrusted databases."
        );
        assert_eq!(
            second(FixKind::Manual),
            "           manual fix: Do not recover untrusted databases."
        );
        assert_eq!(
            second(FixKind::Run),
            "           fix: Do not recover untrusted databases."
        );
    }

    #[test]
    fn a_fix_line_names_an_open_pull_request_and_a_fix_that_did_not_hold() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let url = "https://github.com/o/r/pull/9".to_owned();
        let reported = |pull_request| FixState::Reported {
            at,
            summary: String::new(),
            pull_request,
        };
        assert_eq!(
            line(&reported(Some(url))),
            "pull request open: https://github.com/o/r/pull/9"
        );
        assert_eq!(
            line(&reported(None)),
            "fix reported at 2026-11-05T11:00:00Z; the next sweep checks it"
        );
        assert_eq!(
            line(&FixState::NotHeld { at }),
            "still found after a fix at 2026-11-05T11:00:00Z"
        );
    }

    #[test]
    fn the_report_says_what_attackers_use_and_what_waits_for_a_sweep() {
        let at = "2026-11-05T11:00:00Z".parse().unwrap();
        let open = |key: &str, exploited, commands: Vec<String>| Open {
            key: key.parse().unwrap(),
            severity: Severity::Critical,
            title: "CVE-2024-3094 in xz 5.6.0".to_owned(),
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
            commands,
            fix_kind: FixKind::Run,
            first_seen: Some(at),
            new: true,
            fix_state: None,
        };
        let listed = |lead: Open| Listed {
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
        };
        let mut view = vigil_core::popover_view(Vec::new());
        view.items = vec![listed(open(
            "0000000000000001",
            true,
            vec!["brew upgrade xz".to_owned()],
        ))];
        view.reported = vec![ReportedFix {
            item: listed(open("0000000000000002", false, Vec::new())),
            status: "Fixed · the next sweep confirms it".to_owned(),
            summary: "upgraded\nzlib".to_owned(),
            fixed_at: at,
        }];
        let text = plain(|s| report(s, &view, 7, "5 Nov 2026, 12:00 UTC"));
        for part in [
            "Vigil report  generated 5 Nov 2026, 12:00 UTC\n",
            "\nExploited xz 5.6.0 on This Mac is affected by CVE-2024-3094, which attackers are \
             using now. Fix it first: brew upgrade xz\n",
            "\nNeeds you (1)\n",
            "A backdoor. CISA lists it in its Known Exploited Vulnerabilities catalog.\n",
            "\nFixed · the next sweep confirms it\n──────────────────────────────────\n\n  \
             xz 5.6.0 on This Mac, 5 Nov 2026, 11:00 UTC\n    upgraded\n    zlib\n",
        ] {
            assert!(text.contains(part), "{part:?} in:\n{text}");
        }
        assert!(!text.contains("Nothing is open"), "{text}");
    }

    /// A finding of `ffmpeg 8.1.2` with `advisories`, its fix `fix`.
    fn ffmpeg(key: &str, advisories: &[&str], fix: &str) -> Open {
        Open {
            key: key.parse().unwrap(),
            severity: Severity::High,
            title: "ffmpeg is old".to_owned(),
            name: "ffmpeg".to_owned(),
            version: Some("8.1.2".to_owned()),
            component: None,
            advisories: advisories.iter().map(|&a| a.to_owned()).collect(),
            place: String::new(),
            known_exploited: false,
            confidence: None,
            evidence: String::new(),
            explanation: String::new(),
            fix: fix.to_owned(),
            steps: Vec::new(),
            commands: Vec::new(),
            fix_kind: FixKind::Manual,
            first_seen: Some("2026-11-05T11:00:00Z".parse().unwrap()),
            new: true,
            fix_state: None,
        }
    }

    /// `lead` and `others` as one item on this Mac.
    fn listed(lead: Open, others: Vec<Open>) -> Listed {
        Listed {
            id: lead.key.to_string(),
            target: "This Mac".to_owned(),
            target_key: "mac".to_owned(),
            name: "ffmpeg".to_owned(),
            severity: lead.severity,
            known_exploited: lead.known_exploited,
            advisory_count: (!others.is_empty())
                .then(|| format!("{} advisories", others.len() + 1)),
            lead,
            others,
            needs_you: true,
            first_seen: None,
            new: true,
            fix_scope: None,
            pending_fix: None,
        }
    }

    #[test]
    fn show_labels_each_part_as_it_is() {
        let mut lead = ffmpeg("0000000000000001", &["CVE-2026-1001", "CVE-2026-1002"], "");
        lead.known_exploited = true;
        let text = plain(|s| show(s, &listed(lead, Vec::new()), None));
        assert!(
            text.starts_with("HIGH ffmpeg 8.1.2  exploited in the wild\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "\nAdvisories  CVE-2026-1001  https://nvd.nist.gov/vuln/detail/CVE-2026-1001\n\
                           \x20           CVE-2026-1002  https://nvd.nist.gov/vuln/detail/CVE-2026-1002\n"
            ),
            "the label once: {text}"
        );
        assert!(
            text.contains("CISA lists it in its Known Exploited Vulnerabilities catalog.\n"),
            "{text}"
        );
        assert!(
            text.contains("First seen  2026-11-05T11:00:00Z (new in the last sweep)\n"),
            "{text}"
        );
        assert!(
            !text.contains("\nFix\n") && !text.contains("Manual fix"),
            "no fix: {text}"
        );
        assert!(
            !text.contains("Run it with"),
            "a manual fix is not run: {text}"
        );

        let text = plain(|s| {
            show(
                s,
                &listed(
                    ffmpeg("0000000000000001", &["CVE-2026-1001"], "Upgrade it."),
                    Vec::new(),
                ),
                None,
            );
        });
        assert!(text.contains("\nAdvisory    CVE-2026-1001  "), "{text}");
        assert!(text.contains("\nManual fix\n  Upgrade it.\n"), "{text}");
        assert!(
            !text.contains("\n\n\n"),
            "no explanation, no empty paragraph: {text}"
        );

        // A component: a finding whose fix differs shows its own.
        let item = listed(
            ffmpeg("0000000000000001", &["CVE-2026-1001"], "Upgrade it."),
            vec![
                ffmpeg("0000000000000002", &["CVE-2026-1002"], "Upgrade it."),
                ffmpeg("0000000000000003", &["CVE-2026-1003"], "Patch it."),
            ],
        );
        let text = plain(|s| show(s, &item, None));
        assert_eq!(
            text.matches("Its own fix: Patch it.\n").count(),
            1,
            "{text}"
        );
        assert!(
            text.contains("First seen  not recorded (an advisory is new in the last sweep)\n"),
            "{text}"
        );
    }

    #[test]
    fn a_line_says_exploited_and_colour_marks_only_what_is_open() {
        let mut lead = ffmpeg("0000000000000001", &["CVE-2026-1001"], "Upgrade it.");
        lead.known_exploited = true;
        let line = plain(|s| super::item(s, &listed(lead, Vec::new())));
        assert!(
            line.starts_with("  high     0000000000000001  ffmpeg is old  exploited in the wild\n"),
            "{line}"
        );

        let mut view = vigil_core::popover_view(Vec::new());
        view.counts.high = 1;
        let mut styled = Styled::new(true);
        status(&mut styled, &view, None);
        let text = styled.into_string();
        assert!(text.contains("\u{1b}[38;5;209mhigh 1\u{1b}[0m"), "{text:?}");
        assert!(
            text.contains("critical 0, "),
            "a zero stays plain: {text:?}"
        );
    }

    /// What `paint` makes of `text` in colour.
    fn painted(paint: Paint, text: &str) -> String {
        let mut styled = Styled::new(true);
        styled.paint(paint, text);
        styled.into_string()
    }

    /// A target `label` with open items of each severity as `counts` gives them.
    fn counted(
        label: &str,
        (critical, high, medium, low): (usize, usize, usize, usize),
    ) -> TargetLine {
        let mut counts = vigil_core::popover_view(Vec::new()).counts;
        counts.critical = critical;
        counts.high = high;
        counts.medium = medium;
        counts.low = low;
        TargetLine {
            key: label.to_owned(),
            label: label.to_owned(),
            kind: vigil_core::TargetKind::Server,
            swept: None,
            checked: None,
            counts,
            open: critical + high + medium + low,
            to_confirm: None,
            dismissed: 0,
            fix_all: None,
            warning: None,
        }
    }

    #[test]
    fn the_targets_table_colours_only_counts_above_zero_and_ends_no_line_with_spaces() {
        let mut view = vigil_core::popover_view(Vec::new());
        view.targets = vec![counted("web", (1, 0, 2, 0)), counted("db", (0, 3, 0, 4))];
        let mut styled = Styled::new(true);
        targets(&mut styled, &view);
        let text = styled.into_string();
        // Each column is as wide as its title, the numbers on the right, two spaces after.
        assert!(
            text.contains(&painted(Paint::Heading, "web     ")),
            "{text:?}"
        );
        for (paint, hot, cold) in [
            (Paint::Critical, "       1  ", "       0  "),
            (Paint::High, "   3  ", "   0  "),
            (Paint::Medium, "     2  ", "     0  "),
            (Paint::Low, "  4  ", "  0  "),
        ] {
            assert!(text.contains(&painted(paint, hot)), "{hot:?} in {text:?}");
            assert!(
                !text.contains(&painted(paint, cold)),
                "{cold:?} in {text:?}"
            );
        }

        let text = plain(|s| targets(s, &view));
        for line in text.lines() {
            assert!(!line.ends_with(' '), "{line:?}");
        }
    }

    #[test]
    fn the_report_head_marks_only_what_is_hot_and_above_zero() {
        let mut view = vigil_core::popover_view(Vec::new());
        view.needs_you = 2;
        view.dismissed = 5;
        let mut styled = Styled::new(true);
        report_head(&mut styled, &view, 7, "5 Nov 2026, 12:00 UTC");
        let text = styled.into_string();
        assert!(text.contains(&painted(Paint::Exploited, "2")), "{text:?}");
        // Exploited in the wild is hot but none, and dismissed is not hot.
        assert!(!text.contains(&painted(Paint::Exploited, "0")), "{text:?}");
        assert!(!text.contains(&painted(Paint::Exploited, "5")), "{text:?}");
        assert!(text.contains(&painted(Paint::Heading, "5")), "{text:?}");

        let text = plain(|s| report_head(s, &view, 7, "5 Nov 2026, 12:00 UTC"));
        assert!(
            text.contains(
                "\n2 need you · 0 exploited in the wild · 0 open in all · 0 fixed in 30 days · 5 \
                 dismissed\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_report_separates_the_items_of_a_group_and_lists_recent_fixes() {
        let mut view = vigil_core::popover_view(Vec::new());
        view.items = vec![
            listed(
                ffmpeg("0000000000000001", &["CVE-2026-1001"], "Upgrade it."),
                Vec::new(),
            ),
            listed(
                ffmpeg("0000000000000002", &["CVE-2026-1002"], "Upgrade it."),
                Vec::new(),
            ),
        ];
        let text = plain(|s| report(s, &view, 7, "5 Nov 2026, 12:00 UTC"));
        assert_eq!(text.matches(&"·".repeat(40)).count(), 1, "{text}");
        assert!(!text.contains("Fixed in the last 30 days"), "{text}");

        let latest = Latest {
            target: "mac".to_owned(),
            swept: Some(jiff::Timestamp::now()),
            components: 3,
            open: Vec::new(),
            fixed: vec![Fixed {
                key: "0000000000000003".parse().unwrap(),
                title: "zlib is old".to_owned(),
                fixed_at: jiff::Timestamp::now(),
                summary: "upgraded zlib".to_owned(),
                pull_request: None,
            }],
            dismissed: 0,
            unchecked: vigil_core::Unchecked::default(),
            problem: None,
        };
        let view = vigil_core::popover_view(vec![latest]);
        let text = plain(|s| report(s, &view, 3, "5 Nov 2026, 12:00 UTC"));
        assert!(text.contains("Fixed in the last 30 days"), "{text}");
        assert!(text.contains("zlib is old"), "{text}");
    }
}
