import { cleanup, fireEvent, render, screen, within } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App.tsx";
import { advisory, component, finding, overview, settingsView } from "./fixtures.ts";
import { sceneOf } from "./Orbit.tsx";
import type {
  ApplyPreview,
  FixRunItem,
  Listed,
  Overview,
  PlanView,
  ReportedFix,
  Status,
} from "./overview.ts";

const invoke = vi.hoisted(() => vi.fn());
const handlers = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: (name: string, handler: (event: { payload: unknown }) => void) => {
    handlers.set(name, handler);
    return Promise.resolve(() => handlers.delete(name));
  },
}));
const login = vi.hoisted(() => ({ on: false, fail: false }));
vi.mock("@tauri-apps/plugin-autostart", () => ({
  isEnabled: () => Promise.resolve(login.on),
  enable: () => {
    if (login.fail) {
      return Promise.reject("launchctl refused");
    }
    login.on = true;
    return Promise.resolve();
  },
  disable: () => {
    login.on = false;
    return Promise.resolve();
  },
}));

let shown: Overview;

/** The target line labelled `label`. */
function row(label: string): HTMLElement {
  return screen.getByText(label, { selector: ".t" }).closest(".row") as HTMLElement;
}

/** The target row named `label` in the list's Targets tab. */
function listTarget(label: string): HTMLElement {
  return screen.getByText(label, { selector: ".tname" }).closest(".trow") as HTMLElement;
}

/** A target row's count columns as number and word, dimmed ones in brackets. */
function counts(target: HTMLElement): string[] {
  return [...target.querySelectorAll(".tcount")].map((c) => {
    const text = `${c.querySelector("b")?.textContent ?? ""} ${c.querySelector("small")?.textContent ?? ""}`;
    return c.classList.contains("zero") ? `(${text})` : text;
  });
}

/** The names on the finding rows, top to bottom. */
function names(): string[] {
  return [...document.querySelectorAll("button.row .t")].map(
    (t) => t.firstChild?.textContent ?? "",
  );
}

function answer(extra: Record<string, (args?: unknown) => unknown> = {}) {
  invoke.mockImplementation((command: string, args?: unknown) => {
    if (command === "overview") {
      return Promise.resolve(shown);
    }
    const reply = extra[command];
    return reply === undefined
      ? Promise.reject(new Error(`unexpected ${command}`))
      : Promise.resolve().then(() => reply(args));
  });
}

/** `item` as a fix the agent reported 5 minutes ago, as Rust sets it apart. */
function reportedFix(item: Listed): ReportedFix {
  return {
    item,
    status: "Fixed · the next sweep confirms it",
    summary: `upgraded ${item.name}`,
    fixed_at: new Date(Date.now() - 5 * 60_000).toISOString(),
  };
}

/** How many times the popover has asked Rust for the overview. */
const asks = () => invoke.mock.calls.filter(([command]) => command === "overview").length;

const two = () =>
  overview({
    items: [
      finding("a", { name: "openssl", known_exploited: true, severity: "medium" }),
      finding("b", { name: "lodash", target: "me/app" }),
      finding("c", { name: "zlib", severity: "low", needs_you: false }),
    ],
    needs_you: 2,
    exploited: 1,
    counts: { critical: 0, high: 1, medium: 1, low: 1 },
    headline: "2 findings need you",
    last_swept: "2026-11-06T11:00:00Z",
    first_sweep_hint: null,
  });

/** A repository and a server that both read "web", each with its own items as Rust keys them,
 * a fix reported on the server, and This Mac with nothing open. */
function sameLabel(): Overview {
  const [line] = overview().targets;
  if (line === undefined) {
    throw new Error("the fixture has a target");
  }
  const swept = "2026-11-06T11:00:00Z";
  const server = { target: "web", target_key: "server:web" };
  return overview({
    items: [
      finding("g", { name: "glibc", severity: "critical", ...server }),
      finding("l", { name: "lodash", target: "web", target_key: "github:me/web" }),
      finding("n", { name: "nginx", severity: "medium", needs_you: false, ...server }),
    ],
    reported: [reportedFix(finding("z", { name: "zlib", ...server }))],
    needs_you: 2,
    counts: { critical: 1, high: 1, medium: 1, low: 0 },
    headline: "2 findings need you",
    last_swept: swept,
    first_sweep_hint: null,
    targets: [
      {
        ...line,
        key: "github:me/web",
        label: "web",
        kind: "repo",
        swept,
        checked: "3 components checked",
        counts: { critical: 0, high: 1, medium: 0, low: 0 },
        open: 1,
      },
      {
        ...line,
        key: "server:web",
        label: "web",
        kind: "server",
        swept,
        checked: "139 components checked",
        counts: { critical: 1, high: 0, medium: 1, low: 0 },
        open: 2,
        to_confirm: "1 fix to confirm",
        fix_all: null,
        dismissed: 1,
      },
      { ...line, swept, checked: "12 components checked" },
    ],
  });
}

/** How often the spiral's canvas was painted, and the browser events that repaint it. */
const canvas = vi.hoisted(() => ({
  paints: 0,
  /** Reports a new size for the spiral's canvas, as the browser's ResizeObserver would. */
  resize: undefined as ((width: number, height: number) => void) | undefined,
  /** Reports that the display's pixel ratio changed, as a resolution media query would. */
  moved: undefined as (() => void) | undefined,
}));

/** A 2D context that counts whole paints (one `clearRect` each): jsdom has none. */
const gradient = () => ({ addColorStop: () => undefined });
const context = {
  setTransform: () => undefined,
  clearRect: () => {
    canvas.paints += 1;
  },
  createRadialGradient: gradient,
  createLinearGradient: gradient,
  fillRect: () => undefined,
  beginPath: () => undefined,
  lineTo: () => undefined,
  stroke: () => undefined,
};

/** The target row named `name`: its checked line, count columns (dimmed ones in brackets), bar segments as count and colour, and
 * whether its bar is the all-clear green. */
function targetRow(name: RegExp): {
  sub: string;
  counts: string[];
  bar: string[];
  clear: boolean;
} {
  const button = screen.getByRole("button", { name });
  return {
    sub: button.querySelector(".tsub")?.textContent ?? "",
    counts: counts(button),
    bar: [...button.querySelectorAll<HTMLElement>(".tbar i")].map(
      (i) => `${i.style.flexGrow} ${i.style.getPropertyValue("--c")}`,
    ),
    clear: button.querySelector(".tbar.ok") !== null,
  };
}

/** Renders the popover and opens the list behind the main view. */
async function openList() {
  render(() => <App />);
  fireEvent.click(await screen.findByTitle("Show details"));
}

beforeEach(() => {
  canvas.paints = 0;
  canvas.moved = undefined;
  Object.defineProperty(HTMLCanvasElement.prototype, "getContext", {
    configurable: true,
    value: () => context,
  });
  canvas.resize = undefined;
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(callback: ResizeObserverCallback) {
        canvas.resize = (width, height) =>
          callback([{ contentRect: { width, height } } as ResizeObserverEntry], this);
      }
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.stubGlobal("matchMedia", (query: string) => ({
    media: query,
    matches: false,
    addEventListener: (_: string, listener: () => void) => {
      canvas.moved = listener;
    },
    removeEventListener: () => undefined,
  }));
  invoke.mockReset();
  handlers.clear();
  login.on = false;
  login.fail = false;
  shown = overview();
});
afterEach(cleanup);

/** A sweep on its only target with the agent running, stopping or not. */
function sweeping(stopping: boolean): Overview {
  return overview({
    busy: true,
    status: {
      state: "sweeping",
      step: "grok is judging 3 advisories",
      current: "This Mac",
      done: [],
      pending: [],
      position: 1,
      total: 1,
      percent: 50,
      target_end: 100,
      ticks: [],
      open_ended: true,
      stopping,
      started: new Date().toISOString(),
      step_started: new Date().toISOString(),
    },
  });
}

/** A fix whose agent is running, as Rust reports it. */
function fixing(): Status {
  return {
    state: "fixing",
    title: "other",
    place: "This Mac",
    activity: "upgrading openssl to 3.6.5",
    steps: [
      { label: "preparing the fix", state: "done" },
      { label: "grok is applying the fix", state: "now" },
      { label: "recording the result", state: "next" },
    ],
    started: new Date().toISOString(),
    step_started: new Date(Date.now() - 2 * 60_000).toISOString(),
  };
}

/** One item of a fix's results, with no pull request. */
function runItem(name: string, state: FixRunItem["state"], label: string, summary: string) {
  return { name, state, state_label: label, summary, pull_request: null };
}

/** A Fix all's results, one item in each final state, as Rust reports them. */
function fixRun(): Extract<Status, { state: "fixed" }> {
  return {
    state: "fixed",
    title: "Upgrade 4 components",
    place: "This Mac",
    items: [
      runItem("curl 8.1.2", "fixed", "fixed", "upgraded curl"),
      runItem("sqlite 3.45.1", "partial", "partial", "no newer sqlite release"),
      runItem("ffmpeg 8.1.2", "failed", "failed", "brew failed"),
      runItem("zlib 1.3", "unknown", "no result", "the agent reported nothing for it"),
    ],
    summary: "1 of 4 fixed · 1 partial · 1 failed · 1 with no result",
    finished: new Date().toISOString(),
  };
}

describe("the popover", () => {
  it("asks for an agent first, and opens the agent settings", async () => {
    shown = overview({ agent: null });
    answer({ settings_data: () => settingsView() });
    render(() => <App />);
    expect(await screen.findByText("Choose an agent to start")).toBeTruthy();
    fireEvent.click(screen.getByText("Choose an agent"));
    expect(
      await screen.findByText("Runs each sweep and, after you confirm, each fix."),
    ).toBeTruthy();
  });

  it("lists the findings in the order Rust ranked them, with its headline", async () => {
    shown = two();
    answer();
    await openList();
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
    expect(screen.getByText("1 exploited in the wild")).toBeTruthy();
    expect(names()).toEqual(["openssl", "lodash"]);
    fireEvent.click(screen.getByRole("tab", { name: /All open/ }));
    expect(names()).toEqual(["openssl", "lodash", "zlib"]);
    expect(screen.getByText(/me\/app/)).toBeTruthy();
  });

  it("asks Rust again when it says something changed", async () => {
    answer();
    await openList();
    expect(await screen.findByText("Sweep")).toBeTruthy();
    shown = two();
    handlers.get("changed")?.({ payload: null });
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
  });

  it("asks once more, not once per change, for changes that come while it asks", async () => {
    answer();
    await openList();
    expect(await screen.findByText("Sweep")).toBeTruthy();
    const before = asks();
    shown = two();
    for (let i = 0; i < 5; i += 1) {
      handlers.get("changed")?.({ payload: null });
    }
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(asks() - before).toBe(2);
  });

  it("leaves changes for when the settings close", async () => {
    answer({ settings_data: () => settingsView() });
    await openList();
    fireEvent.click(await screen.findByLabelText("Settings"));
    fireEvent.click(screen.getByText("Settings…"));
    expect(await screen.findByText("Done")).toBeTruthy();
    const before = asks();
    shown = two();
    handlers.get("changed")?.({ payload: null });
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(asks()).toBe(before);
    fireEvent.click(screen.getByText("Done"));
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
    expect(asks()).toBe(before + 1);
  });

  it("shows a running sweep's place as Rust counts it", async () => {
    shown = overview({
      busy: true,
      status: {
        state: "sweeping",
        step: "reading Homebrew",
        current: "me/app",
        done: ["This Mac"],
        pending: ["web"],
        position: 2,
        total: 3,
        percent: 50,
        target_end: 66,
        ticks: [33.3, 66.6],
        open_ended: true,
        stopping: false,
        started: new Date().toISOString(),
        step_started: new Date(Date.now() - 3 * 60_000).toISOString(),
      },
    });
    answer();
    await openList();
    expect(await screen.findByText("Sweeping me/app")).toBeTruthy();
    expect(screen.getByText(/target 2 of 3/)).toBeTruthy();
    expect(screen.getByText("reading Homebrew")).toBeTruthy();
    expect(screen.getByText("50%")).toBeTruthy();
    expect(screen.getByText("3 min")).toBeTruthy();

    const bar = screen.getByRole("progressbar", { name: "Sweep progress" });
    expect(bar.getAttribute("aria-valuenow")).toBe("50");
    expect(bar.getAttribute("aria-valuetext")).toBe("50%, reading Homebrew");
    const fill = bar.querySelector<HTMLElement>(".sweep-bar-fill");
    const work = bar.querySelector<HTMLElement>(".sweep-bar-work");
    expect(fill?.style.width).toBe("50%");
    expect([work?.style.left, work?.style.width]).toEqual(["50%", "16%"]);
    const ticks = [...bar.querySelectorAll<HTMLElement>(".sweep-bar-tick")];
    expect(ticks.map((t) => t.style.left)).toEqual(["33.3%", "66.6%"]);
  });

  it("fills the bar without the moving part while a step has a known length", async () => {
    shown = overview({
      busy: true,
      status: {
        state: "sweeping",
        step: "NVD 1/1: apple:macos",
        current: "This Mac",
        done: [],
        pending: [],
        position: 1,
        total: 1,
        percent: 27,
        target_end: 100,
        ticks: [],
        open_ended: false,
        stopping: false,
        started: new Date().toISOString(),
        step_started: new Date().toISOString(),
      },
    });
    answer();
    await openList();
    const bar = await screen.findByRole("progressbar", { name: "Sweep progress" });
    expect(bar.querySelector<HTMLElement>(".sweep-bar-fill")?.style.width).toBe("27%");
    expect(bar.querySelector(".sweep-bar-work")).toBeNull();
    expect(bar.querySelectorAll(".sweep-bar-tick")).toHaveLength(0);
  });

  it("marks an open item's pending fix as Rust decides it over all its findings", async () => {
    const at = new Date().toISOString();
    const reported = { state: "reported", at, summary: "upgraded", pull_request: null } as const;
    shown = overview({
      items: [
        // A fix reported for one advisory, but a later sweep still found another.
        component(
          "a",
          [
            advisory("a1", { name: "curl", fix_state: reported }),
            advisory("a2", { name: "curl", fix_state: { state: "not_held", at } }),
          ],
          { pending_fix: "not_held" },
        ),
        {
          ...finding("b", {
            name: "lodash",
            fix_state: { ...reported, pull_request: "https://x/pull/9" },
          }),
          pending_fix: "pull_request",
        },
        { ...finding("c", { name: "zlib" }), pending_fix: "not_held" },
      ],
      needs_you: 3,
      headline: "3 findings need you",
      last_swept: at,
      first_sweep_hint: null,
    });
    answer();
    await openList();
    await screen.findByText("curl");
    expect(within(row("curl")).getByText("Still found after a fix")).toBeTruthy();
    expect(within(row("curl")).queryByText("Fix reported")).toBeNull();
    expect(within(row("lodash")).getByText("Pull request open")).toBeTruthy();
    expect(within(row("zlib")).getByText("Still found after a fix")).toBeTruthy();

    // Each advisory in the detail still says what its own fix came to.
    fireEvent.click(row("curl"));
    const advisories = await screen.findByRole("list", { name: "Advisories" });
    expect(within(advisories).getByText("Fix reported")).toBeTruthy();
    expect(within(advisories).getByText("Still found after a fix")).toBeTruthy();
  });

  it("lists confirmed fixes in a tab of their own and when all is clear", async () => {
    const confirmed = {
      key: "f",
      title: "curl 8.0.0 is old",
      target: "This Mac",
      fixed_at: new Date(Date.now() - 5 * 60_000).toISOString(),
      summary: "upgraded curl to 8.11",
      pull_request: "https://github.com/o/r/pull/9",
    };
    shown = { ...two(), fixed: [confirmed] };
    answer();
    await openList();
    const tab = await screen.findByRole("tab", { name: /Fixed/ });
    expect(within(tab).getByText("1")).toBeTruthy();
    fireEvent.click(tab);
    const list = await screen.findByRole("list", { name: "Fixed" });
    expect(within(list).getByText("curl 8.0.0 is old")).toBeTruthy();
    expect(within(list).getByText("upgraded curl to 8.11")).toBeTruthy();
    expect(within(list).getByText("5 min ago")).toBeTruthy();
    expect(within(list).getByText(/pull\/9/)).toBeTruthy();

    cleanup();
    shown = overview({
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      all_clear: true,
      fixed: [confirmed],
    });
    answer();
    await openList();
    expect(await screen.findByText("All clear")).toBeTruthy();
    expect(screen.getByText("Fixed in the last 30 days")).toBeTruthy();
    expect(screen.getByRole("list", { name: "Fixed" })).toBeTruthy();
  });

  it("lists a reported fix green under Fixed, above the confirmed ones, and not as open", async () => {
    const node = finding("n", { name: "node.js", version: "22.22.2", known_exploited: true });
    shown = {
      ...two(),
      reported: [reportedFix(node)],
      fixed: [
        {
          key: "f",
          title: "curl 8.0.0 is old",
          target: "This Mac",
          fixed_at: "2026-11-06T11:00:00Z",
          summary: "upgraded curl",
          pull_request: null,
        },
      ],
    };
    answer();
    await openList();
    fireEvent.click(await screen.findByRole("tab", { name: /All open/ }));
    expect(names()).toEqual(["openssl", "lodash", "zlib"]);

    const tab = screen.getByRole("tab", { name: /Fixed/ });
    expect(within(tab).getByText("2")).toBeTruthy();
    fireEvent.click(tab);
    const list = await screen.findByRole("list", { name: "Fixed" });
    const rows = [...list.querySelectorAll(".fixed-row .t")].map((t) => t.textContent);
    expect(rows).toEqual(["node.js22.22.2", "curl 8.0.0 is old"]);
    const first = list.querySelector(".fixed-row") as HTMLElement;
    const status = within(first).getByText("Fixed · the next sweep confirms it");
    expect(status.classList.contains("confirming")).toBe(true);
    expect(within(first).getByText("upgraded node.js")).toBeTruthy();
    expect(within(first).getByText("5 min ago")).toBeTruthy();
    expect(first.querySelector(".icon.done")).not.toBeNull();
  });

  it("cancels a running sweep, and shows it stopping", async () => {
    shown = sweeping(false);
    answer({ cancel_sweep: () => null });
    await openList();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(invoke).toHaveBeenCalledWith("cancel_sweep");

    shown = sweeping(true);
    handlers.get("changed")?.({ payload: null });
    const stopping = await screen.findByRole("button", { name: "Stopping…" });
    expect((stopping as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Stopping the agent and cleaning up…")).toBeTruthy();
  });

  it("says which sources failed instead of all clear, in no box, and keeps Sweep", async () => {
    const warning = "pipx, NVD for 3 products";
    shown = overview({
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      headline: "Not fully checked",
      all_clear: false,
      warning: `This Mac: ${warning}`,
      targets: overview().targets.map((t) => ({
        ...t,
        swept: "2026-11-06T11:00:00Z",
        checked: "12 components checked",
        warning,
      })),
    });
    answer();
    render(() => <App />);
    await screen.findByTitle("Show details");
    // The owner's decision, 2026-11-13: no box; the row says it, the target's screen names it.
    expect(document.querySelector(".banner")).toBeNull();
    expect(screen.queryByText(/pipx/)).toBeNull();
    expect(document.querySelector(".orbit.green")).toBeNull();
    expect(sceneOf(shown)).toEqual({ mood: "unswept" });
    const mac = targetRow(/^This Mac/);
    expect(mac.sub).toBe("12 components checked · not fully checked");
    expect(mac.clear).toBe(false);
    const orbitRow = screen.getByRole("button", { name: /^This Mac, not fully checked, 12 / });
    expect(orbitRow.getAttribute("aria-label")).not.toContain("clear");

    fireEvent.click(orbitRow);
    expect(await screen.findByText(/· not fully checked: pipx, NVD for 3 products$/)).toBeTruthy();
    expect(document.querySelector(".banner")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));

    fireEvent.click(await screen.findByTitle("Show details"));
    expect(await screen.findByText("Not fully checked", { selector: "h1" })).toBeTruthy();
    expect(document.querySelector(".banner")).toBeNull();
    expect(screen.getByRole("button", { name: "Sweep" })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /Targets/ }));
    expect(listTarget("This Mac").textContent).toContain("not fully checked");
    expect(listTarget("This Mac").textContent).not.toContain("pipx");
    expect(listTarget("This Mac").querySelector(".open svg")).toBeNull();

    // With something open the row still says it was not fully checked.
    cleanup();
    shown = {
      ...shown,
      items: two().items,
      targets: shown.targets.map((t) => ({ ...t, open: 2 })),
    };
    answer();
    await openList();
    fireEvent.click(await screen.findByRole("tab", { name: /Targets/ }));
    expect(listTarget("This Mac").textContent).toContain("not fully checked");
  });

  it("labels the items Vigil does not fix, keeps their advice, and offers them no Fix", async () => {
    shown = {
      ...two(),
      items: [
        finding("p", {
          name: "python",
          fix: "Run that work with Homebrew Python 3.14.10",
          steps: ["Call /opt/homebrew/bin/python3"],
          commands: [],
          fix_kind: "manual",
        }),
        finding("s", {
          name: "sqlite",
          fix: "Do not pipe .recover output into sqlite3",
          steps: ["Upgrade sqlite once a fixed version is released"],
          commands: [],
          fix_kind: "no_release",
        }),
        component("f", [
          advisory("f1", { name: "ffmpeg", commands: [], fix_kind: "no_release" }),
          advisory("f2", { name: "ffmpeg", commands: [], fix_kind: "no_release" }),
        ]),
        finding("c", { name: "curl" }),
      ],
    };
    answer({ mark_fixed: () => null });
    await openList();

    const tags = (name: string) =>
      [...row(name).querySelectorAll(".tag")].map((tag) => tag.textContent);
    expect(tags("python")).toEqual(["Manual fix"]);
    expect(tags("sqlite")).toEqual(["No fix released yet"]);
    expect(tags("curl")).toEqual([]);
    // The advice stays on the row, after the wrench.
    expect(row("python").querySelector(".fix")?.textContent).toBe(
      "Run that work with Homebrew Python 3.14.10",
    );
    expect(row("sqlite").querySelector(".fix")?.textContent).toBe(
      "Do not pipe .recover output into sqlite3",
    );

    fireEvent.click(row("python"));
    await screen.findByRole("heading", { level: 2 });
    expect(screen.queryByRole("button", { name: "Fix…" })).toBeNull();
    expect(screen.getByRole("button", { name: "Dismiss…" })).toBeTruthy();
    const steps = screen.getByRole("list", { name: "Steps to take" });
    expect(steps.textContent).toBe("Call /opt/homebrew/bin/python3");
    expect(screen.getByText(/Vigil has no commands to run for this fix/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));

    fireEvent.click(row("sqlite"));
    await screen.findByRole("heading", { level: 2 });
    expect(screen.queryByRole("button", { name: "Fix…" })).toBeNull();
    expect(screen.getByText(/No released version fixes this yet/)).toBeTruthy();
    expect(screen.getByRole("list", { name: "Steps to take" }).textContent).toBe(
      "Upgrade sqlite once a fixed version is released",
    );
    fireEvent.click(screen.getByRole("button", { name: "Back" }));

    // A component's advisories are dismissed below; the user can still say they fixed it.
    fireEvent.click(row("ffmpeg"));
    await screen.findByRole("heading", { level: 2 });
    expect(screen.queryByRole("button", { name: "Fix…" })).toBeNull();
    const actions = document.querySelector(".detail > .dacts");
    expect([...(actions?.querySelectorAll("button") ?? [])].map((b) => b.textContent)).toEqual([
      "I fixed it…",
    ]);
    fireEvent.click(screen.getByRole("button", { name: "Back" }));

    // Marked fixed with a note: the whole component, and the detail closes.
    fireEvent.click(row("ffmpeg"));
    await screen.findByRole("heading", { level: 2 });
    fireEvent.click(screen.getByRole("button", { name: "I fixed it…" }));
    expect(
      screen.getByText(/^Every advisory of it shows as fixed until the next sweep/),
    ).toBeTruthy();
    fireEvent.input(screen.getByLabelText("What did you do? (optional)"), {
      target: { value: "Built ffmpeg from source" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Mark fixed" }));
    expect(invoke).toHaveBeenCalledWith("mark_fixed", {
      key: "f1",
      note: "Built ffmpeg from source",
    });
    await vi.waitFor(() => expect(screen.queryByRole("heading", { level: 2 })).toBeNull());

    fireEvent.click(row("curl"));
    await screen.findByRole("heading", { level: 2 });
    expect(screen.getByRole("button", { name: "Fix…" })).toBeTruthy();
    expect(screen.queryByRole("list", { name: "Steps to take" })).toBeNull();
  });

  it("shows all clear once a sweep found nothing", async () => {
    const empty = overview();
    shown = overview({
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      dismissed: 2,
      all_clear: true,
      targets: empty.targets.map((t) => ({ ...t, swept: "2026-11-06T11:00:00Z" })),
    });
    answer();
    await openList();
    expect(await screen.findByText("All clear")).toBeTruthy();
    expect(screen.getByText(/2 dismissed/)).toBeTruthy();
    // Its targets are the shared target rows: four dimmed zeros and the green bar.
    expect(counts(listTarget("This Mac"))).toEqual([
      "(0 critical)",
      "(0 high)",
      "(0 medium)",
      "(0 low)",
    ]);
    expect(listTarget("This Mac").querySelector(".tbar.ok")).not.toBeNull();
  });
});

describe("a finding", () => {
  it("runs its fix only after the preview, steps and notes included, is confirmed", async () => {
    shown = two();
    answer({
      fix_preview: () => ({
        preview: 7,
        destination: "this Mac",
        summary: "Update openssl",
        steps: ["Check nothing pins openssl", "Upgrade it"],
        commands: ["brew upgrade openssl"],
        agent: "claude",
        notes: ["Uses your edited prompt, prompts/fix.md."],
      }),
      fix: () => null,
    });
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    fireEvent.click(screen.getByText("Fix…"));
    const confirm = await screen.findByText(/with full access\?/);
    expect(within(confirm).getByText("this Mac")).toBeTruthy();
    expect(screen.getByText("Update openssl")).toBeTruthy();
    // The agent is told the user confirmed the steps, so the question shows them.
    const steps = screen.getByRole("list", { name: "Steps the fix takes" });
    expect(
      within(steps)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual(["Check nothing pins openssl", "Upgrade it"]);
    expect(screen.getByLabelText("Commands the fix runs").textContent).toContain(
      "brew upgrade openssl",
    );
    expect(screen.getByText("Uses your edited prompt, prompts/fix.md.")).toBeTruthy();
    expect(invoke).not.toHaveBeenCalledWith("fix", expect.anything());
    fireEvent.click(screen.getByText("Run fix"));
    // The number Rust gave the preview runs exactly the plan shown, once.
    expect(invoke).toHaveBeenCalledWith("fix", { preview: 7 });
    expect((screen.getByText("Run fix") as HTMLButtonElement).disabled).toBe(true);

    // The finding stays selected, but once the fix runs its steps replace the confirmation.
    shown = { ...two(), busy: true, status: fixing() };
    handlers.get("changed")?.({ payload: null });
    expect(await screen.findByRole("list", { name: "Fix progress" })).toBeTruthy();
    expect(screen.queryByText("Run fix")).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  it("is dismissed with the reason given", async () => {
    shown = two();
    answer({ dismiss: () => null });
    await openList();
    fireEvent.click(await screen.findByText("lodash"));
    fireEvent.click(screen.getByText("Dismiss…"));
    const reason = screen.getByLabelText("Why does this not apply?");
    fireEvent.input(reason, { target: { value: "never loaded" } });
    fireEvent.submit((reason as HTMLInputElement).form as HTMLFormElement);
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("dismiss", { key: "b", reason: "never loaded" }),
    );
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
  });

  it("shows a running fix's steps as Rust places them", async () => {
    shown = {
      ...two(),
      busy: true,
      status: fixing(),
    };
    answer();
    render(() => <App />);
    const steps = await screen.findByRole("list", { name: "Fix progress" });
    const rows = within(steps).getAllByRole("listitem");
    expect(rows.map((r) => r.className)).toEqual(["step done", "step now", "step next"]);
    expect(rows[1]?.getAttribute("aria-current")).toBe("step");
    // One spinner, on the running step: a second in the header only distracts.
    expect(document.querySelector(".headline .spin")).toBeNull();
    expect(rows[1]?.querySelectorAll(".spin")).toHaveLength(1);
    expect(document.querySelectorAll(".spin")).toHaveLength(1);
    expect(within(rows[1] as HTMLElement).getByText("grok is applying the fix")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("2 min")).toBeTruthy();
    expect(screen.getByText("other")).toBeTruthy();
    expect(screen.getByText("This Mac · started just now")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("upgrading openssl to 3.6.5")).toBeTruthy();
    expect(within(rows[0] as HTMLElement).queryByText("upgrading openssl to 3.6.5")).toBeNull();
    expect(rows[0]?.getAttribute("aria-current")).toBeNull();
    const live = document.querySelector("[aria-live=polite]");
    expect(live?.textContent?.trim()).toBe("grok is applying the fix");
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  it("cannot be fixed while a sweep runs", async () => {
    shown = {
      ...two(),
      busy: true,
      status: fixing(),
    };
    answer();
    render(() => <App />);
    expect(await screen.findByText("Fixing")).toBeTruthy();
  });
});

/** ffmpeg 8.1.2 with three advisories, `f2` exploited and so the lead, as Rust ranks them. */
function ffmpeg(keys: readonly string[] = ["f2", "f1", "f3"]): Overview["items"][number] {
  const all = {
    f1: {
      severity: "critical",
      explanation: "Overflow in the demuxer.",
      evidence: "8.1.2 < 8.1.3",
    },
    f2: { severity: "medium", explanation: "Crash on a crafted file.", known_exploited: true },
    f3: { severity: "low", explanation: "Leaks a little memory.", evidence: "only with -i" },
  } as const;
  const found = keys.map((key) =>
    advisory(key, {
      ...all[key as keyof typeof all],
      name: "ffmpeg",
      version: "8.1.2",
      place: "Homebrew formula ffmpeg",
      advisories: [`CVE-2026-${key}`],
      fix: "Upgrade ffmpeg.",
      commands: ["brew upgrade ffmpeg"],
    }),
  );
  const [lead, ...others] = found;
  if (lead === undefined) {
    throw new Error("a component has at least one finding");
  }
  return component("c-ffmpeg", [lead, ...others], {
    severity: "critical",
    known_exploited: keys.includes("f2"),
  });
}

const grouped = (item = ffmpeg()) =>
  overview({
    items: [
      item,
      finding("i", {
        name: "default_branch_protection",
        version: null,
        advisories: [],
        place: "",
        severity: "low",
        needs_you: false,
        target: "me/app",
      }),
    ],
    needs_you: 1,
    exploited: 1,
    counts: { critical: 1, high: 0, medium: 0, low: 1 },
    headline: "1 finding needs you",
    last_swept: "2026-11-06T11:00:00Z",
    first_sweep_hint: null,
  });

describe("a component", () => {
  it("is one row with its worst severity, how many advisories and one fix", async () => {
    shown = grouped();
    answer();
    await openList();
    await screen.findByText("ffmpeg");
    expect(names()).toEqual(["ffmpeg"]);
    const ffmpegRow = screen.getByText("ffmpeg").closest("button") as HTMLElement;
    expect(within(ffmpegRow).getByRole("img", { name: "critical" })).toBeTruthy();
    expect(within(ffmpegRow).getByText("3 advisories")).toBeTruthy();
    expect(within(ffmpegRow).getByText("Exploited")).toBeTruthy();
    expect(within(ffmpegRow).getByText("Upgrade ffmpeg.")).toBeTruthy();
    expect(within(ffmpegRow).queryByText(/CVE-2026/)).toBeNull();
    expect(within(screen.getByRole("tab", { name: /All open/ })).getByText("2")).toBeTruthy();
    expect(within(screen.getByRole("tab", { name: /Needs you/ })).getByText("1")).toBeTruthy();
    expect(screen.getByRole("img", { name: "1 critical, 0 high, 0 medium, 1 low" })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /All open/ }));
    expect(names()).toEqual(["ffmpeg", "default_branch_protection"]);
  });

  it("goes by the name Rust gives it, a formula's over its product's", async () => {
    const curl = component("c-curl", [
      advisory("l", { name: "libcurl", version: "8.11.0" }),
      advisory("c", { name: "curl", version: "8.11.0" }),
    ]);
    shown = { ...grouped({ ...curl, name: "curl" }) };
    answer();
    await openList();
    expect(await screen.findByText("curl")).toBeTruthy();
    expect(screen.queryByText("libcurl")).toBeNull();
    fireEvent.click(screen.getByText("curl"));
    expect((await screen.findByRole("heading")).textContent).toBe("curl 8.11.0");
  });

  it("is what the main view counts", async () => {
    shown = grouped();
    answer();
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(count.textContent).toBe("1need you1 exploitedShow details");
  });

  it("lists each advisory with its own severity, explanation and evidence", async () => {
    shown = grouped();
    answer();
    await openList();
    fireEvent.click(await screen.findByText("ffmpeg"));
    const list = await screen.findByRole("list", { name: "Advisories" });
    const advisories = within(list).getAllByRole("listitem");
    expect(advisories.map((a) => a.querySelector("summary")?.textContent)).toEqual([
      "CVE-2026-f2Exploitedmedium",
      "CVE-2026-f1critical",
      "CVE-2026-f3low",
    ]);
    const [, f1] = advisories;
    expect(within(f1 as HTMLElement).getByText("Overflow in the demuxer.")).toBeTruthy();
    expect(within(f1 as HTMLElement).getByText("8.1.2 < 8.1.3")).toBeTruthy();
    expect(within(f1 as HTMLElement).getByText("f1")).toBeTruthy();
    // One fix for the component, its commands once; dismissing is per advisory.
    expect(screen.getAllByText("brew upgrade ffmpeg")).toHaveLength(1);
    expect(screen.getByText("3 advisories")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Dismiss…" })).toHaveLength(3);
  });

  it("runs the lead's fix, saying it is for the component", async () => {
    shown = grouped();
    answer({
      fix_preview: () => ({
        preview: 3,
        destination: "this Mac",
        summary: "Upgrade ffmpeg.",
        steps: [],
        commands: ["brew upgrade ffmpeg"],
        agent: "claude",
        notes: [],
      }),
      fix: () => null,
    });
    await openList();
    fireEvent.click(await screen.findByText("ffmpeg"));
    fireEvent.click(screen.getByText("Fix…"));
    expect(await screen.findByText(/which all 3 advisories are in; the next sweep/)).toBeTruthy();
    expect(invoke).toHaveBeenCalledWith("fix_preview", { key: "f2" });
    // The lead dismissed elsewhere while the preview shows: Run fix still runs the fix shown.
    shown = grouped(ffmpeg(["f1", "f3"]));
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect(screen.getByText("2 advisories")).toBeTruthy());
    fireEvent.click(screen.getByText("Run fix"));
    expect(invoke).toHaveBeenCalledWith("fix", { preview: 3 });
    expect(screen.queryByRole("list", { name: "Steps the fix takes" })).toBeNull();
  });

  it("marks an advisory whose fix did not hold, not only the lead", async () => {
    const item = ffmpeg();
    const [f1, f3] = item.others;
    if (f1 === undefined || f3 === undefined) {
      throw new Error("ffmpeg has three findings");
    }
    const at = "2026-11-06T10:00:00Z";
    shown = grouped({ ...item, others: [{ ...f1, fix_state: { state: "not_held", at } }, f3] });
    answer();
    await openList();
    fireEvent.click(await screen.findByText("ffmpeg"));
    const list = await screen.findByRole("list", { name: "Advisories" });
    const [, held] = within(list).getAllByRole("listitem");
    expect(within(held as HTMLElement).getByText("Still found after a fix")).toBeTruthy();
  });

  it("dismisses one advisory and keeps showing the rest", async () => {
    shown = grouped();
    answer({ dismiss: () => null });
    await openList();
    fireEvent.click(await screen.findByText("ffmpeg"));
    const list = await screen.findByRole("list", { name: "Advisories" });
    const f1 = within(list).getAllByRole("listitem")[1] as HTMLElement;
    fireEvent.click(within(f1).getByRole("button", { name: "Dismiss…" }));
    const reason = within(f1).getByLabelText("Why does this not apply?");
    fireEvent.input(reason, { target: { value: "no demuxer" } });
    fireEvent.submit((reason as HTMLInputElement).form as HTMLFormElement);
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("dismiss", { key: "f1", reason: "no demuxer" }),
    );

    shown = grouped(ffmpeg(["f2", "f3"]));
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect(screen.getByText("2 advisories")).toBeTruthy());
    expect(screen.getByRole("list", { name: "Advisories" })).toBeTruthy();

    // With every advisory dismissed the item is gone, and so is its detail.
    shown = { ...grouped(), items: [] };
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect(screen.queryByText("ffmpeg")).toBeNull());
  });
});

describe("the summary", () => {
  it("says when nothing was swept yet, and sweeps on demand", async () => {
    shown = overview({ headline: "Not swept yet", first_sweep_hint: "Rust's first-sweep line" });
    answer({ sweep_now: () => null });
    await openList();
    expect(await screen.findByText("Rust's first-sweep line")).toBeTruthy();
    // The headline says it once; the line under it shows Rust's hint, not a repeat.
    expect(screen.getAllByText(/not swept yet/i)).toHaveLength(1);
    expect(screen.queryByText(/exploited in the wild/)).toBeNull();
    fireEvent.click(screen.getByText("Sweep"));
    expect(invoke).toHaveBeenCalledWith("sweep_now");
  });

  it("shows a failed sweep, and why Sweep was refused", async () => {
    shown = {
      ...two(),
      status: { state: "failed", error: "Last sweep: no agent chosen" },
    };
    answer();
    invoke.mockImplementation((command: string) =>
      command === "overview" ? Promise.resolve(shown) : Promise.reject("a sweep is running"),
    );
    await openList();
    expect(await screen.findByText(/Last sweep: no agent chosen/)).toBeTruthy();
    expect(screen.getByText(/swept .* ago/)).toBeTruthy();
    fireEvent.click(screen.getByText("Sweep"));
    expect(await screen.findByText("a sweep is running")).toBeTruthy();
  });

  it("draws one bar part per severity found, and labels every severity", async () => {
    shown = two();
    answer();
    await openList();
    await screen.findByText("2 findings need you");
    const bar = document.querySelector(".bar") as HTMLElement;
    expect(bar.getAttribute("aria-label")).toBe("0 critical, 1 high, 1 medium, 1 low");
    expect([...bar.querySelectorAll("i")].map((i) => i.className)).toEqual([
      "high",
      "medium",
      "low",
    ]);
    expect((bar.querySelector("i") as HTMLElement).style.flexGrow).toBe("1");
    const legend = document.querySelectorAll(".legend > span");
    expect([...legend].map((s) => s.className)).toEqual(["none", "", "", ""]);
  });

  it("has no bar without findings", async () => {
    shown = overview({ headline: "All clear" });
    answer();
    await openList();
    await screen.findByText("Sweep");
    expect(document.querySelector(".bar")).toBeNull();
  });
});

describe("the tabs", () => {
  it("show Rust's counts, mark the open one, and say when one is empty", async () => {
    shown = overview({
      items: [finding("c", { severity: "low", needs_you: false })],
      counts: { critical: 0, high: 0, medium: 0, low: 1 },
      headline: "1 open, none urgent",
    });
    answer();
    await openList();
    const needs = await screen.findByRole("tab", { name: /Needs you/ });
    expect(needs.textContent).toBe("Needs you 0");
    expect(needs.getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText("Nothing critical, high or exploited is open.")).toBeTruthy();
    const all = screen.getByRole("tab", { name: /All open/ });
    fireEvent.click(all);
    expect(all.getAttribute("aria-selected")).toBe("true");
    expect(needs.getAttribute("aria-selected")).toBe("false");
    expect(screen.getByRole("tab", { name: /Targets/ }).textContent).toBe("Targets 1");
  });

  it("list each target with what its last sweep found", async () => {
    shown = {
      ...two(),
      targets: [
        {
          key: "mac",
          label: "This Mac",
          kind: "mac",
          swept: "2026-11-06T11:00:00Z",
          checked: "42 components checked",
          counts: { critical: 0, high: 6, medium: 0, low: 0 },
          open: 6,
          to_confirm: null,
          fix_all: null,
          warning: null,
          dismissed: 1,
        },
        {
          key: "server:web",
          label: "web",
          kind: "server",
          swept: "2026-11-06T11:00:00Z",
          checked: "3 components checked",
          counts: { critical: 0, high: 0, medium: 0, low: 0 },
          open: 0,
          to_confirm: null,
          fix_all: null,
          warning: null,
          dismissed: 0,
        },
        {
          key: "github:me/app",
          label: "me/app",
          kind: "repo",
          swept: null,
          checked: null,
          counts: { critical: 0, high: 0, medium: 0, low: 0 },
          open: 0,
          to_confirm: null,
          fix_all: null,
          warning: null,
          dismissed: 0,
        },
        {
          key: "server:db",
          label: "db",
          kind: "server",
          swept: "2026-11-06T11:00:00Z",
          checked: "9 components checked",
          counts: { critical: 1, high: 0, medium: 2, low: 0 },
          open: 3,
          to_confirm: null,
          fix_all: null,
          warning: null,
          dismissed: 0,
        },
      ],
    };
    answer();
    await openList();
    fireEvent.click(await screen.findByRole("tab", { name: /Targets/ }));
    // Several severities are named worst first, in the main view's words.
    expect(listTarget("db").querySelector(".sr-only")?.textContent).toBe(
      "3 open: 1 critical, 2 medium",
    );
    expect(
      within(listTarget("This Mac")).getByText(
        /42 components checked · swept .* ago · 1 dismissed/,
      ),
    ).toBeTruthy();
    // Every severity in its column, as on the main view, and the ones it has named in words.
    expect(counts(listTarget("This Mac"))).toEqual([
      "(0 critical)",
      "6 high",
      "(0 medium)",
      "(0 low)",
    ]);
    expect(listTarget("This Mac").querySelector(".sr-only")?.textContent).toBe("6 open: 6 high");
    expect(listTarget("This Mac").querySelector(".tbar i")?.getAttribute("style")).toContain(
      "--high",
    );
    expect(listTarget("This Mac").querySelector(".open")?.textContent).toBe("6 open");
    expect(listTarget("web").textContent).not.toContain("dismissed");
    expect(listTarget("web").querySelector(".sr-only")?.textContent).toBe("clear");
    expect(listTarget("web").querySelector(".tbar.ok")).not.toBeNull();
    expect(listTarget("web").querySelector(".open svg")).not.toBeNull();
    expect(listTarget("web").querySelector(".open")?.textContent).toBe(" clear");
    // The drawn counts are hidden from screen readers, so each severity is read once.
    expect(listTarget("This Mac").querySelector(".tcounts")?.getAttribute("aria-hidden")).toBe(
      "true",
    );
    // Long lists scroll in their own focusable pane, under the summary and tabs.
    expect(screen.getByRole("group", { name: "Targets" }).classList.contains("pane")).toBe(true);
    expect(screen.getByRole("group", { name: "Targets" }).tabIndex).toBe(0);
    expect(
      within(listTarget("me/app")).getByText("not swept yet", { selector: ".tsub" }),
    ).toBeTruthy();
    expect(counts(listTarget("me/app"))).toEqual([
      "(– critical)",
      "(– high)",
      "(– medium)",
      "(– low)",
    ]);
    expect(listTarget("me/app").querySelector(".sr-only")?.textContent).toBe("not swept yet");
    expect(listTarget("me/app").querySelector(".open")?.textContent).toBe("");
    // The status is in the sentence, so the drawn one is not read a second time.
    expect(listTarget("This Mac").querySelector(".open")?.getAttribute("aria-hidden")).toBe("true");
  });
});

describe("the rows", () => {
  it("show the version, advisories, place, fix and tags Rust gave", async () => {
    shown = overview({
      items: [
        finding("a", { known_exploited: true, new: true }),
        finding("b", { new: true, version: null, advisories: [], place: "", first_seen: null }),
      ],
      needs_you: 2,
      headline: "2 findings need you",
    });
    answer();
    await openList();
    const a = (await screen.findByText("pkg-a")).closest("button") as HTMLElement;
    expect(within(a).getByText("1.0.0")).toBeTruthy();
    expect(within(a).getByText("GHSA-a")).toBeTruthy();
    expect(within(a).getByText(/This Mac · \/Users\/me\/code/)).toBeTruthy();
    expect(within(a).getByText("Update to 1.0.1")).toBeTruthy();
    // Tags sit on the advisories' line, so the age alone fills the right column.
    expect(a.querySelector(".tagline")?.textContent).toBe("GHSA-aExploited");
    expect(within(a).queryByText("New")).toBeNull();
    expect(a.querySelector(".age")?.textContent).not.toBe("");
    const b = screen.getByText("pkg-b").closest("button") as HTMLElement;
    expect(within(b).getByText("New")).toBeTruthy();
    expect(b.querySelector(".ver, .id")).toBeNull();
    expect(b.querySelector(".age")?.textContent).toBe("");
    expect(within(b).getByText("This Mac").textContent).toBe("This Mac");
  });
});

describe("the detail", () => {
  it("shows everything about the finding, and goes back with Back or Escape", async () => {
    shown = two();
    answer();
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    expect(screen.getByText("Reachable from the app.")).toBeTruthy();
    expect(screen.getByText("npm install pkg@1.0.1")).toBeTruthy();
    expect(screen.getByText("a", { selector: "dd" })).toBeTruthy();
    expect(screen.getByText(/exploited in the wild \(CISA KEV\)/)).toBeTruthy();
    expect(screen.getByText(/ ago$/, { selector: "dd" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Enter" });
    expect(screen.getByText("Reachable from the app.")).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByText("Reachable from the app.")).toBeNull();
    fireEvent.click(screen.getByText("lodash"));
    fireEvent.click(screen.getByText("Back"));
    expect(screen.getByText("2 findings need you")).toBeTruthy();
  });

  it("leaves out the parts a finding does not have", async () => {
    shown = overview({
      items: [
        finding("x", {
          version: null,
          advisories: [],
          commands: [],
          explanation: "",
          place: "",
          first_seen: null,
        }),
      ],
      needs_you: 1,
    });
    answer();
    await openList();
    fireEvent.click(await screen.findByText("pkg-x"));
    expect(document.querySelector(".detail .ver, .detail .id, .cmd, .why")).toBeNull();
    expect(screen.queryByText("Found")).toBeNull();
  });

  it("shows why a fix or a dismissal failed, and cancels both", async () => {
    shown = two();
    invoke.mockImplementation((command: string) => {
      if (command === "overview") {
        return Promise.resolve(shown);
      }
      if (command === "fix_preview") {
        return Promise.resolve({
          preview: 1,
          destination: "this Mac",
          summary: "s",
          steps: [],
          commands: [],
          agent: "claude",
          notes: [],
        });
      }
      return Promise.reject(`${command} refused`);
    });
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    fireEvent.click(screen.getByText("Fix…"));
    fireEvent.click(await screen.findByText("Run fix"));
    expect(await screen.findByText("fix refused")).toBeTruthy();
    // Refused, it can be asked again.
    expect((screen.getByText("Run fix") as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByText("Run fix")).toBeNull();
    fireEvent.click(screen.getByText("Dismiss…"));
    const reason = screen.getByLabelText("Why does this not apply?") as HTMLInputElement;
    fireEvent.input(reason, { target: { value: "x" } });
    fireEvent.submit(reason.form as HTMLFormElement);
    expect(await screen.findByText("dismiss refused")).toBeTruthy();
    expect(screen.getByText("Reachable from the app.")).toBeTruthy();
    fireEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByLabelText("Why does this not apply?")).toBeNull();
  });

  it("shows why a fix preview was refused", async () => {
    shown = two();
    answer();
    invoke.mockImplementation((command: string, args?: { key: string }) =>
      command === "overview"
        ? Promise.resolve(shown)
        : Promise.reject(`no fix for ${args?.key ?? "?"}`),
    );
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    fireEvent.click(screen.getByText("Fix…"));
    expect(await screen.findByText("no fix for a")).toBeTruthy();
  });

  it("disables fixing while the app is busy", async () => {
    shown = two();
    answer();
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    const fix = screen.getByText("Fix…") as HTMLButtonElement;
    expect(fix.disabled).toBe(false);
    // A sweep, not a fix: a running fix shows its steps instead of the finding.
    shown = { ...two(), busy: true, status: sweeping(false).status };
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect(fix.disabled).toBe(true));
  });
});

describe("a finished fix", () => {
  it("stays after the run, each item in its final state, its line at the bottom", async () => {
    shown = { ...two(), status: fixing() };
    answer();
    render(() => <App />);
    expect(await screen.findByRole("list", { name: "Fix progress" })).toBeTruthy();

    shown = { ...two(), status: fixRun() };
    handlers.get("changed")?.({ payload: null });
    const results = await screen.findByRole("list", { name: "Fix results" });
    const rows = within(results).getAllByRole("listitem");
    expect(rows.map((r) => r.className)).toEqual([
      "step result fixed",
      "step result partial",
      "step result failed",
      "step result unknown",
    ]);
    expect(rows.map((r) => r.querySelector(".st")?.textContent)).toEqual([
      "fixed",
      "partial",
      "failed",
      "no result",
    ]);
    expect(rows.map((r) => r.querySelector(".icon")?.getAttribute("class"))).toEqual([
      "icon done",
      "icon partial",
      "icon failed",
      "icon wait",
    ]);
    expect(screen.getByText("Upgrade 4 components")).toBeTruthy();
    expect(screen.getByText(/^This Mac · finished/)).toBeTruthy();
    // The summaries wait behind Details: the rows stay one line each.
    expect(screen.queryByText("no newer sqlite release")).toBeNull();

    // The line is Rust's, below the rows, and no banner at the top says it again.
    const line = screen.getByRole("status");
    expect(line.textContent).toBe("1 of 4 fixed · 1 partial · 1 failed · 1 with no result");
    expect(results.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(document.querySelector(".banner")).toBeNull();
    expect(screen.queryByText(/^Fix (partial|failed)/)).toBeNull();

    // It stays when the popover asks again, until it is closed.
    handlers.get("changed")?.({ payload: null });
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(screen.getByRole("list", { name: "Fix results" })).toBeTruthy();
  });

  it("opens one row's summary with its Details", async () => {
    shown = { ...two(), status: fixRun() };
    answer();
    render(() => <App />);
    const details = await screen.findByRole("button", { name: "Details: sqlite 3.45.1" });
    expect(details.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(details);
    expect(details.getAttribute("aria-expanded")).toBe("true");
    const opened = details.closest("li") as HTMLElement;
    expect(within(opened).getByText("no newer sqlite release")).toBeTruthy();
    // Only that row.
    expect(screen.queryByText("upgraded curl")).toBeNull();
    expect(screen.queryByText("brew failed")).toBeNull();
    fireEvent.click(details);
    expect(screen.queryByText("no newer sqlite release")).toBeNull();
  });

  it("shows a repository fix's pull request in its details", async () => {
    const one: Status = {
      ...fixRun(),
      items: [
        {
          name: "CVE-1 in lodash 1.0.0",
          state: "fixed",
          state_label: "fixed",
          summary: "opened a pull request",
          pull_request: "https://github.com/me/app/pull/7",
        },
      ],
      summary: "1 of 1 fixed",
    };
    shown = { ...two(), status: one };
    answer();
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^Details/ }));
    expect(screen.getByText("Pull request: https://github.com/me/app/pull/7")).toBeTruthy();
  });

  it("shows the log's end on Show log, and why when it cannot be shown", async () => {
    shown = { ...two(), status: fixRun() };
    let missing = false;
    answer({
      fix_log: () =>
        missing
          ? Promise.reject("no fix's results are showing")
          : {
              text: "reading fixes.json\nno newer sqlite release",
              note: "The last 64 KB of 196 KB.",
            },
    });
    render(() => <App />);
    const toggle = await screen.findByRole("button", { name: "Show log" });
    expect(screen.queryByLabelText("Agent log")).toBeNull();
    fireEvent.click(toggle);
    const log = await screen.findByLabelText("Agent log");
    expect(invoke).toHaveBeenCalledWith("fix_log");
    expect(log.tagName).toBe("PRE");
    expect(log.textContent).toBe("reading fixes.json\nno newer sqlite release");
    expect(screen.getByText("The last 64 KB of 196 KB.")).toBeTruthy();
    expect(toggle.textContent).toBe("Hide log");
    fireEvent.click(toggle);
    expect(screen.queryByLabelText("Agent log")).toBeNull();

    missing = true;
    fireEvent.click(screen.getByRole("button", { name: "Show log" }));
    expect((await screen.findByRole("alert")).textContent).toBe("no fix's results are showing");
    expect(screen.queryByLabelText("Agent log")).toBeNull();
  });

  it("closes back to the finding it was started from, with Close or Escape", async () => {
    shown = two();
    answer({ close_fix: () => null });
    await openList();
    fireEvent.click(await screen.findByText("openssl"));
    expect(screen.getByText("Fix…")).toBeTruthy();

    shown = { ...two(), status: fixRun() };
    handlers.get("changed")?.({ payload: null });
    await screen.findByRole("list", { name: "Fix results" });
    expect(screen.queryByText("Fix…")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(invoke).toHaveBeenCalledWith("close_fix");
    // Rust closes them; the next overview has no results, and the finding shows again.
    shown = two();
    handlers.get("changed")?.({ payload: null });
    expect(await screen.findByText("Fix…")).toBeTruthy();

    shown = { ...two(), status: fixRun() };
    handlers.get("changed")?.({ payload: null });
    await screen.findByRole("list", { name: "Fix results" });
    invoke.mockClear();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(invoke).toHaveBeenCalledWith("close_fix");
  });

  it("closes back to the target a Fix all was started from", async () => {
    shown = sameLabel();
    answer({ close_fix: () => null });
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^web, 2 open/ }));
    expect(names()).toEqual(["glibc", "nginx"]);

    shown = { ...sameLabel(), status: fixRun() };
    handlers.get("changed")?.({ payload: null });
    await screen.findByRole("list", { name: "Fix results" });
    expect(names()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    shown = sameLabel();
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect(names()).toEqual(["glibc", "nginx"]));
    expect(screen.getByRole("button", { name: "Back" })).toBeTruthy();
  });

  it("clears an older error when a fix starts, so none sits over its results", async () => {
    shown = two();
    answer({ sweep_now: () => Promise.reject("an older refusal") });
    await openList();
    fireEvent.click(await screen.findByText("Sweep"));
    expect(await screen.findByText("an older refusal")).toBeTruthy();

    shown = { ...two(), status: fixing() };
    handlers.get("changed")?.({ payload: null });
    await screen.findByRole("list", { name: "Fix progress" });
    expect(screen.queryByText("an older refusal")).toBeNull();
    shown = { ...two(), status: fixRun() };
    handlers.get("changed")?.({ payload: null });
    await screen.findByRole("list", { name: "Fix results" });
    expect(document.querySelector(".banner")).toBeNull();
  });

  it("shows a fix that ended without results as Rust's failure, whenever it opens", async () => {
    // Rust keeps it in the status, so a popover opened later still shows it.
    shown = { ...two(), status: { state: "failed", error: "Last fix: a sweep or fix is running" } };
    answer();
    render(() => <App />);
    const banner = await screen.findByText("Last fix: a sweep or fix is running");
    expect(banner.className).toBe("banner bad");
    expect(screen.queryByRole("list", { name: "Fix results" })).toBeNull();
    fireEvent.click(screen.getByTitle("Show details"));
    expect(screen.getByText("Last fix: a sweep or fix is running")).toBeTruthy();
  });
});

describe("a problem", () => {
  it("with the config opens the settings", async () => {
    shown = overview({ problem: "config.toml line 3: bad", targets: [] });
    answer({ settings_data: () => settingsView() });
    render(() => <App />);
    expect(await screen.findByText("config.toml line 3: bad")).toBeTruthy();
    fireEvent.click(screen.getByText("Open settings"));
    expect(await screen.findByText("Done")).toBeTruthy();
    expect(document.querySelector(".foot")).toBeNull();
    fireEvent.click(screen.getByText("Done"));
    expect(document.querySelector(".foot")).not.toBeNull();
    expect(invoke.mock.calls.filter(([c]) => c === "overview").length).toBeGreaterThan(1);
  });

  it("does not hide the targets Rust could still read", async () => {
    shown = { ...two(), problem: "a report cannot be read" };
    answer();
    await openList();
    expect(await screen.findByText("2 findings need you")).toBeTruthy();
  });
});

describe("the footer", () => {
  it("names the agent and schedule, or says there is no agent", async () => {
    answer();
    await openList();
    expect(await screen.findByText("Claude Code · manual")).toBeTruthy();
    cleanup();
    shown = overview({ agent: null });
    render(() => <App />);
    expect(await screen.findByText("no agent · manual")).toBeTruthy();
  });

  it("opens a menu with settings, launch at login and quit", async () => {
    answer({ settings_data: () => settingsView(), quit: () => null });
    await openList();
    const gear = await screen.findByLabelText("Settings");
    expect(screen.queryByRole("menu")).toBeNull();
    fireEvent.click(gear);
    expect(gear.getAttribute("aria-expanded")).toBe("true");
    fireEvent.click(gear);
    expect(screen.queryByRole("menu")).toBeNull();
    fireEvent.click(gear);
    fireEvent.click(screen.getByText("Quit Vigil"));
    expect(invoke).toHaveBeenCalledWith("quit");
    fireEvent.click(screen.getByText("Settings…"));
    expect(await screen.findByText("Done")).toBeTruthy();
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("launch at login", () => {
  it("shows the real setting, and turns it on and off", async () => {
    login.on = true;
    answer();
    await openList();
    fireEvent.click(await screen.findByLabelText("Settings"));
    const box = screen.getByLabelText("Launch at login") as HTMLInputElement;
    await vi.waitFor(() => expect(box.checked).toBe(true));
    fireEvent.change(box, { target: { checked: false } });
    await vi.waitFor(() => expect(login.on).toBe(false));
    // Let the toggle read the setting back before the next click.
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(box.checked).toBe(false);
    fireEvent.change(box, { target: { checked: true } });
    await vi.waitFor(() => expect(login.on).toBe(true));
    expect(box.checked).toBe(true);
  });

  it("shows why it could not be turned on, and stays off", async () => {
    login.fail = true;
    answer();
    await openList();
    fireEvent.click(await screen.findByLabelText("Settings"));
    const box = screen.getByLabelText("Launch at login") as HTMLInputElement;
    fireEvent.change(box, { target: { checked: true } });
    expect(await screen.findByText("launchctl refused")).toBeTruthy();
    await vi.waitFor(() => expect(box.checked).toBe(false));
  });
});

describe("state across commands", () => {
  it("clears an old error when Sweep is pressed again", async () => {
    shown = two();
    let calls = 0;
    invoke.mockImplementation((command: string) => {
      if (command === "overview") {
        return Promise.resolve(shown);
      }
      calls += 1;
      return calls === 1 ? Promise.reject("busy") : new Promise(() => undefined);
    });
    await openList();
    fireEvent.click(await screen.findByText("Sweep"));
    expect(await screen.findByText("busy")).toBeTruthy();
    fireEvent.click(screen.getByText("Sweep"));
    expect(screen.queryByText("busy")).toBeNull();
  });

  it("says nothing about dismissals when there are none", async () => {
    shown = overview({
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      all_clear: true,
    });
    answer();
    await openList();
    const text = (await screen.findByText(/target swept/)).textContent ?? "";
    expect(text).not.toContain("dismissed");
    expect(text).toMatch(/1 target swept .* ago\. Nothing open\./);
  });
});

describe("the main view", () => {
  it("shows what needs you and the targets, and no finding", async () => {
    shown = two();
    answer();
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(within(count).getByText("2")).toBeTruthy();
    expect(within(count).getByText("need you")).toBeTruthy();
    expect(within(count).getByText("1 exploited")).toBeTruthy();
    // The owner removed the most urgent finding's card (2026-11-11): a target leads to it.
    expect(screen.queryByText(/openssl/)).toBeNull();
    // With items open and no plan, the one card is the review's.
    const cards = document.querySelectorAll(".orbit .recent");
    expect([...cards].map((c) => c.textContent)).toEqual([
      "Review what is open3 items · the agent plans what to fix, dismiss or leave›",
    ]);
    expect(screen.getByRole("button", { name: /^This Mac/ })).toBeTruthy();
    expect(screen.getByText(/^swept .* ago$/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sweep now" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open report" })).toBeTruthy();
    // The settings menu moves to the top; the footer would not fit under the spiral.
    expect(document.querySelector(".foot")).toBeNull();
    expect(screen.getByRole("button", { name: "Settings" })).toBeTruthy();
  });

  it("with only reported fixes left, shows them to confirm, green, and opens Fixed", async () => {
    const node = component("n", [
      advisory("n1", { name: "node.js", version: "22.22.2", known_exploited: true }),
      advisory("n2", { name: "node.js", version: "22.22.2" }),
    ]);
    shown = overview({
      reported: [reportedFix(node)],
      list_tab: "fixed",
      to_confirm: { count: 1, label: "to confirm" },
      headline: "1 fix to confirm",
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      targets: overview().targets.map((t) => ({
        ...t,
        swept: "2026-11-06T11:00:00Z",
        checked: "12 components checked",
        to_confirm: "1 fix to confirm",
      })),
    });
    answer();
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(count.textContent).toBe("1to confirmShow details");
    expect(within(count).getByText("1").classList.contains("n")).toBe(true);
    expect(within(count).getByText("to confirm").classList.contains("l")).toBe(true);
    expect(document.querySelector(".recent")).toBeNull();
    expect(screen.queryByText(/node\.js/)).toBeNull();
    expect(sceneOf(shown)).toEqual({ mood: "clear" });
    expect(sceneOf(overview())).toEqual({ mood: "unswept" });
    expect(sceneOf(two()).mood).toBe("findings");

    const mac = targetRow(/^This Mac/);
    expect(mac.sub).toBe("12 components checked · 1 fix to confirm");
    expect(mac.clear).toBe(false);
    expect(mac.counts).toEqual(["(0 critical)", "(0 high)", "(0 medium)", "(0 low)"]);
    expect(screen.getByRole("button", { name: /^This Mac, 1 fix to confirm,/ })).toBeTruthy();
    expect(screen.getByText("1 fix to confirm", { selector: ".confirming" })).toBeTruthy();

    fireEvent.click(count);
    const tab = await screen.findByRole("tab", { name: /Fixed/ });
    expect(tab.getAttribute("aria-selected")).toBe("true");
    const list = screen.getByRole("list", { name: "Fixed" });
    expect(within(list).getByText("2 advisories")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Targets/ }));
    const target = listTarget("This Mac");
    const status = within(target).getByText("1 fix to confirm", { selector: ".confirming" });
    expect(status.classList.contains("confirming")).toBe(true);
    expect(within(target).queryByText(/clear/)).toBeNull();
    expect(target.querySelector(".tbar.ok")).toBeNull();
  });

  it("counts what is open when nothing needs you", async () => {
    shown = overview({
      items: [finding("c", { name: "zlib", severity: "low", needs_you: false })],
      counts: { critical: 0, high: 0, medium: 0, low: 1 },
      headline: "1 open, none urgent",
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
    });
    answer();
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(count.textContent).toBe("1openShow details");
  });

  it("says when nothing was swept yet", async () => {
    shown = overview({ headline: "Not swept yet" });
    answer();
    render(() => <App />);
    expect(await screen.findByText("Not swept yet")).toBeTruthy();
    expect(
      screen.getByText("Sweep checks your targets against the newest advisories."),
    ).toBeTruthy();
  });

  it("ends with the startup disk: its name, used and free parts, size, and free space", async () => {
    shown = overview({
      disk: {
        name: "Macintosh HD",
        size: "245 GB",
        label: "Macintosh HD: 28 GB free of 245 GB",
        used_percent: 88.6,
        free_percent: 11.4,
      },
    });
    answer();
    render(() => <App />);
    const bar = await screen.findByRole("img", { name: "Macintosh HD: 28 GB free of 245 GB" });
    const disk = bar.closest(".orbit-disk");
    expect(disk?.getAttribute("title")).toBe("Macintosh HD: 28 GB free of 245 GB");
    expect(disk?.textContent).toBe("Macintosh HD245 GB");
    const used = bar.querySelector<HTMLElement>(".used");
    const free = bar.querySelector<HTMLElement>(".free");
    expect(used?.style.flexGrow).toBe("88.6");
    expect(free?.style.flexGrow).toBe("11.4");
    // Below the actions: the last thing in the main view.
    expect(document.querySelector(".orbit > :last-child")).toBe(disk);
  });

  it("draws no empty part of the disk's bar", async () => {
    const full = {
      name: "Full",
      size: "0 GB",
      label: "Full: 0 GB free of 0 GB",
    };
    shown = overview({ disk: { ...full, used_percent: 100, free_percent: 0 } });
    answer();
    render(() => <App />);
    const bar = await screen.findByRole("img", { name: "Full: 0 GB free of 0 GB" });
    expect(bar.querySelector(".used")).toBeTruthy();
    expect(bar.querySelector(".free")).toBeNull();
  });

  it("has no disk row when Rust could not read the disk", async () => {
    shown = overview({ disk: null });
    answer();
    render(() => <App />);
    expect(await screen.findByRole("button", { name: "Sweep now" })).toBeTruthy();
    expect(document.querySelector(".orbit-disk")).toBeNull();
    expect(screen.queryByRole("img", { name: /free of/ })).toBeNull();
  });

  it("shows a running sweep's progress, and cancels it", async () => {
    shown = sweeping(false);
    answer({ cancel_sweep: () => null });
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(count.textContent).toBe("50%grok is judging 3 advisoriesShow details");
    expect(screen.getByText("sweeping This Mac")).toBeTruthy();
    const bar = screen.getByRole("progressbar", { name: "Sweep progress" });
    expect(bar.querySelector("i")?.style.width).toBe("50%");
    expect(screen.getByText(/^target 1 of 1 · started/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Sweep now" })).toBeNull();
    expect(screen.getByRole("button", { name: "Open last report" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(invoke).toHaveBeenCalledWith("cancel_sweep");

    shown = sweeping(true);
    handlers.get("changed")?.({ payload: null });
    const stopping = await screen.findByRole("button", { name: "Stopping…" });
    expect((stopping as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows all clear in green, with the fixes confirmed", async () => {
    shown = overview({
      last_swept: "2026-11-06T11:00:00Z",
      first_sweep_hint: null,
      all_clear: true,
      target_count: "3 targets",
      schedule: "every 6 hours",
      targets: overview().targets.map((t) => ({
        ...t,
        swept: "2026-11-06T11:00:00Z",
        checked: "12 components checked",
      })),
      fixed: [
        {
          key: "f",
          title: "curl",
          target: "This Mac",
          fixed_at: "2026-11-06T11:00:00Z",
          summary: "upgraded",
          pull_request: null,
        },
      ],
    });
    answer();
    render(() => <App />);
    const count = await screen.findByTitle("Show details");
    expect(count.textContent).toBe("Clearnothing openShow details");
    expect(document.querySelector(".orbit.green")).not.toBeNull();
    expect(screen.getByText("1 fixed in the last 30 days")).toBeTruthy();
    expect(screen.getByText("3 targets · every 6 hours")).toBeTruthy();
    expect(targetRow(/^This Mac/)).toEqual({
      sub: "12 components checked",
      counts: ["(0 critical)", "(0 high)", "(0 medium)", "(0 low)"],
      bar: [],
      clear: true,
    });
  });

  it("opens the list from the count, and goes back with Back or Escape", async () => {
    shown = two();
    answer();
    render(() => <App />);
    fireEvent.click(await screen.findByTitle("Show details"));
    expect(screen.getByText("2 findings need you")).toBeTruthy();
    expect(screen.getByRole("tab", { name: /Needs you/ }).getAttribute("aria-selected")).toBe(
      "true",
    );
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(await screen.findByTitle("Show details")).toBeTruthy();
    fireEvent.click(screen.getByTitle("Show details"));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(await screen.findByTitle("Show details")).toBeTruthy();
  });

  it("shows each target's counts in fixed severity columns and a bar, worst first", async () => {
    const swept = "2026-11-06T11:00:00Z";
    const line = overview().targets[0];
    if (line === undefined) {
      throw new Error("the fixture has a target");
    }
    shown = {
      ...two(),
      targets: [
        {
          ...line,
          label: "web",
          kind: "server",
          swept,
          checked: "139 components checked",
          counts: { critical: 1, high: 5, medium: 2, low: 1 },
          open: 9,
        },
        { ...line, label: "me/app", kind: "repo", swept, checked: "3 components checked" },
        {
          ...line,
          label: "big",
          kind: "server",
          swept,
          checked: "900 components checked",
          counts: { critical: 100, high: 0, medium: 12, low: 0 },
          open: 112,
        },
        { ...line, label: "This Mac", swept: null, checked: null },
      ],
    };
    answer();
    render(() => <App />);
    await screen.findByTitle("Show details");
    expect(targetRow(/^web/)).toEqual({
      sub: "139 components checked",
      counts: ["1 critical", "5 high", "2 medium", "1 low"],
      bar: ["1 #ff3b3b", "5 #ff8a1f", "2 #ffe14a", "1 #8fa2ff"],
      clear: false,
    });
    expect(
      screen.getByRole("button", {
        name: "web, 9 open: 1 critical, 5 high, 2 medium, 1 low, 139 components checked",
      }),
    ).toBeTruthy();
    // Every severity keeps its column: a zero beside a count is dimmed, not dropped.
    expect(targetRow(/^big/).counts).toEqual(["100 critical", "(0 high)", "12 medium", "(0 low)"]);
    expect(targetRow(/^me\/app/)).toEqual({
      sub: "3 components checked",
      counts: ["(0 critical)", "(0 high)", "(0 medium)", "(0 low)"],
      bar: [],
      clear: true,
    });
    expect(
      screen.getByRole("button", { name: "me/app, clear, 3 components checked" }),
    ).toBeTruthy();
    expect(targetRow(/^This Mac/)).toEqual({
      sub: "not swept yet",
      counts: ["(– critical)", "(– high)", "(– medium)", "(– low)"],
      bar: [],
      clear: false,
    });
    expect(screen.getByRole("button", { name: "This Mac, not swept yet" })).toBeTruthy();
    expect(document.querySelector(".trows.stale")).toBeNull();

    // A sweep keeps the last counts in place, faded.
    shown = { ...sweeping(false), targets: shown.targets };
    handlers.get("changed")?.({ payload: null });
    await screen.findByText("sweeping This Mac");
    expect(document.querySelector(".trows.stale")).not.toBeNull();
    expect(targetRow(/^web/).counts).toEqual(["1 critical", "5 high", "2 medium", "1 low"]);
  });

  it("shows why the last sweep failed", async () => {
    shown = { ...two(), status: { state: "failed", error: "Last sweep: grok exited with 1" } };
    answer();
    render(() => <App />);
    expect(await screen.findByText("Last sweep: grok exited with 1")).toBeTruthy();
  });

  it("shows a running sweep's steps behind the main view, and goes back", async () => {
    shown = sweeping(false);
    answer();
    render(() => <App />);
    fireEvent.click(await screen.findByTitle("Show details"));
    expect(await screen.findByText("Sweeping This Mac")).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(await screen.findByText("sweeping This Mac")).toBeTruthy();
  });

  it("opens a target's findings, then one's detail with Fix, and goes back step by step", async () => {
    shown = sameLabel();
    answer();
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^web, 2 open/ }));

    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("web");
    expect(screen.getByText(/^139 components checked · swept .* ago · 1 dismissed$/)).toBeTruthy();
    // Picked by key: the repository also reads "web", and its lodash is not here.
    expect(names()).toEqual(["glibc", "nginx"]);
    const fixed = screen.getByRole("list", { name: "Fixed" });
    expect(within(fixed).getByText("zlib")).toBeTruthy();
    expect(within(fixed).getByText("Fixed · the next sweep confirms it")).toBeTruthy();

    fireEvent.click(row("glibc"));
    expect((await screen.findByRole("heading", { level: 2 })).textContent).toBe("glibc 1.0.0");
    expect(screen.getByRole("button", { name: "Fix…" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(names()).toEqual(["glibc", "nginx"]);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(await screen.findByTitle("Show details")).toBeTruthy();
  });

  it("shows Fix all only where Rust labelled it, and runs the list it confirmed", async () => {
    const base = sameLabel();
    shown = {
      ...base,
      targets: base.targets.map((t) =>
        t.key === "server:web" ? { ...t, fix_all: "Fix all 2" } : t,
      ),
    };
    const preview = {
      preview: 5,
      destination: "the server web, through `ssh -- web`",
      agent: "claude",
      confirm: "Fix all 2",
      notes: ["The agent runs on this Mac with full access and reads what the server prints."],
      items: [
        {
          name: "glibc 1.0.0",
          summary: "Upgrade glibc.",
          steps: ["Hold the old kernel"],
          commands: ["sudo apt-get install --only-upgrade libc6"],
        },
        {
          name: "nginx 1.0.0",
          summary: "Upgrade nginx.",
          steps: [],
          commands: ["sudo apt-get install --only-upgrade nginx"],
        },
      ],
    };
    answer({ fix_all_preview: () => preview, fix: () => null });
    render(() => <App />);

    // The repository, which Rust gave no label, has no button.
    fireEvent.click(await screen.findByRole("button", { name: /^web, 1 open/ }));
    expect(screen.queryByRole("button", { name: /Fix all/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));

    fireEvent.click(await screen.findByRole("button", { name: /^web, 2 open/ }));
    fireEvent.click(screen.getByRole("button", { name: "Fix all 2" }));
    expect(invoke).toHaveBeenCalledWith("fix_all_preview", { target: "server:web" });
    const asked = await screen.findByRole("region", { name: "Fix all" });
    expect(asked.textContent).toContain(
      "Run these 2 fixes on the server web, through `ssh -- web` with claude, with full access, in one run?",
    );
    const fixes = within(asked).getByRole("list", { name: "Fixes to run" });
    expect(
      within(fixes)
        .getAllByRole("heading")
        .map((h) => h.textContent),
    ).toEqual(["glibc 1.0.0", "nginx 1.0.0"]);
    expect(within(fixes).getByLabelText("Commands for nginx 1.0.0").textContent).toBe(
      "$ sudo apt-get install --only-upgrade nginx\n",
    );
    expect(within(fixes).getByLabelText("Steps for glibc 1.0.0").textContent).toBe(
      "Hold the old kernel",
    );
    expect(within(fixes).queryByLabelText("Steps for nginx 1.0.0")).toBeNull();
    expect(asked.textContent).toContain("reads what the server prints");
    // The question replaces the rows and the button until it is answered.
    expect(names()).toEqual([]);
    expect(document.querySelector(".headline .pill")).toBeNull();

    fireEvent.click(within(asked).getByRole("button", { name: "Cancel" }));
    expect(names()).toEqual(["glibc", "nginx"]);
    expect(invoke).not.toHaveBeenCalledWith("fix", expect.anything());

    fireEvent.click(screen.getByRole("button", { name: "Fix all 2" }));
    const again = await screen.findByRole("region", { name: "Fix all" });
    fireEvent.click(within(again).getByRole("button", { name: "Fix all 2" }));
    expect(invoke).toHaveBeenCalledWith("fix", { preview: 5 });
  });

  it("shows why Fix all cannot run, and disables it while something runs", async () => {
    const base = sameLabel();
    const labelled = base.targets.map((t) =>
      t.key === "server:web" ? { ...t, fix_all: "Fix all 2" } : t,
    );
    shown = { ...base, targets: labelled };
    answer({
      fix_all_preview: () =>
        Promise.reject(new Error("nothing was run: glibc 1.0.0: g is dismissed")),
    });
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^web, 2 open/ }));
    fireEvent.click(screen.getByRole("button", { name: "Fix all 2" }));
    expect(
      await screen.findByText("Error: nothing was run: glibc 1.0.0: g is dismissed"),
    ).toBeTruthy();

    shown = { ...base, targets: labelled, busy: true };
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() =>
      expect(
        (screen.getByRole("button", { name: "Fix all 2" }) as HTMLButtonElement).disabled,
      ).toBe(true),
    );
  });

  it("opens a target's findings from the list's Targets tab, and goes back to the tab", async () => {
    shown = sameLabel();
    answer();
    await openList();
    fireEvent.click(await screen.findByRole("tab", { name: /Targets/ }));
    fireEvent.click(listTarget("This Mac"));

    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("This Mac");
    expect(screen.getByText("Nothing is open.")).toBeTruthy();
    expect(screen.queryByRole("list", { name: "Fixed" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(screen.getByRole("tab", { name: /Targets/ }).getAttribute("aria-selected")).toBe("true");
  });

  it("says a target not swept yet has nothing to show", async () => {
    shown = overview();
    answer();
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^This Mac/ }));
    expect(screen.getByText("not swept yet", { selector: ".sub" })).toBeTruthy();
    expect(screen.getByText("Not swept yet.")).toBeTruthy();
  });

  it("sweeps and opens the report, and shows why the report did not open", async () => {
    shown = two();
    answer({
      sweep_now: () => null,
      open_report: () => Promise.reject(new Error("no sweep has a report yet")),
    });
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: "Sweep now" }));
    expect(invoke).toHaveBeenCalledWith("sweep_now");
    fireEvent.click(screen.getByRole("button", { name: "Open report" }));
    expect(invoke).toHaveBeenCalledWith("open_report");
    expect(await screen.findByText("Error: no sweep has a report yet")).toBeTruthy();
  });

  it("paints a still picture, again only when the state, size or display changes", async () => {
    const frames = vi.spyOn(window, "requestAnimationFrame");
    shown = sweeping(false);
    answer();
    render(() => <App />);
    await screen.findByTitle("Show details");
    // Nothing is painted before layout gives the canvas a size.
    expect(canvas.paints).toBe(0);
    canvas.resize?.(360, 372);
    const first = canvas.paints;
    expect(first).toBe(1);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(canvas.paints).toBe(first);
    expect(frames).not.toHaveBeenCalled();
    frames.mockRestore();

    shown = two();
    handlers.get("changed")?.({ payload: null });
    await screen.findByText("need you");
    expect(canvas.paints).toBe(first + 1);

    // A banner taking room resizes the canvas.
    canvas.resize?.(360, 300);
    expect(canvas.paints).toBe(first + 2);

    // The popover moved to a display with another density.
    vi.stubGlobal("devicePixelRatio", 3);
    canvas.moved?.();
    expect(canvas.paints).toBe(first + 3);
  });
});

describe("an update", () => {
  const ready = { version: "0.1.0", checks: true, checked: null, problem: null, ready: "0.2.0" };

  it("restarts only on the click, and waits while a sweep or fix runs", async () => {
    shown = overview({ agent: null, busy: true, update: ready });
    answer({ restart_to_update: () => null });
    render(() => <App />);
    const restart = await screen.findByRole("button", { name: "Restart to update" });
    expect(screen.getByText(/Update ready: Vigil 0\.2\.0/)).toBeTruthy();
    expect(screen.getByText(/after this run ends/)).toBeTruthy();
    expect((restart as HTMLButtonElement).disabled).toBe(true);

    shown = overview({ agent: null, update: ready });
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() => expect((restart as HTMLButtonElement).disabled).toBe(false));
    expect(invoke).not.toHaveBeenCalledWith("restart_to_update");
    fireEvent.click(restart);
    expect(invoke).toHaveBeenCalledWith("restart_to_update");
    expect(restart.textContent).toBe("Installing…");
    expect((restart as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows Rust's reason when the install is refused", async () => {
    shown = overview({ agent: null, update: ready });
    answer({
      restart_to_update: () => {
        throw new Error("cannot install Vigil 0.2.0: permission denied");
      },
    });
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: "Restart to update" }));
    expect(await screen.findByText(/cannot install Vigil 0\.2\.0/)).toBeTruthy();
    const again = await screen.findByRole("button", { name: "Restart to update" });
    expect((again as HTMLButtonElement).disabled).toBe(false);
  });

  it("asks for Full Disk Access only while macOS withholds it, and opens its pane", async () => {
    shown = overview({ agent: null, needs_full_disk_access: true });
    answer({ open_full_disk_access: () => null });
    render(() => <App />);
    const open = await screen.findByRole("button", { name: "Open System Settings" });
    expect(screen.getByText(/Login items are not checked/)).toBeTruthy();
    fireEvent.click(open);
    expect(invoke).toHaveBeenCalledWith("open_full_disk_access");

    shown = overview({ agent: null });
    handlers.get("changed")?.({ payload: null });
    await vi.waitFor(() =>
      expect(screen.queryByRole("button", { name: "Open System Settings" })).toBeNull(),
    );
  });

  it("offers no restart while none is ready", async () => {
    shown = overview({ agent: null });
    answer();
    render(() => <App />);
    expect(await screen.findByText("Choose an agent to start")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Restart to update" })).toBeNull();
  });
});

/** A plan that fixes openssl on This Mac, dismisses zlib and leaves lodash. */
function plan(changes: Partial<PlanView> = {}): PlanView {
  return {
    reviewed: new Date(Date.now() - 5 * 60_000).toISOString(),
    agent: "Claude Code",
    summary: "Fix 1, dismiss 1, leave 1: a major upgrade.",
    stale: false,
    fix: 1,
    dismiss: 1,
    leave: 1,
    items: [
      {
        key: "00000000000000a1",
        name: "openssl 3.0.1",
        target: "This Mac",
        severity: "high",
        known_exploited: true,
        decision: "fix",
        reason: "3.0.1 is in range; 3.0.15 fixes it",
        fix: "Upgrade openssl",
        fix_kind: "run",
      },
      {
        key: "00000000000000b2",
        name: "zlib 1.3",
        target: "This Mac",
        severity: "low",
        known_exploited: false,
        decision: "dismiss",
        reason: "the affected function is not built",
        fix: "Upgrade zlib",
        fix_kind: "run",
      },
      {
        key: "00000000000000c3",
        name: "lodash 3.10",
        target: "me/app",
        severity: "medium",
        known_exploited: false,
        decision: "leave",
        reason: "a major upgrade",
        fix: "Upgrade lodash to 4",
        fix_kind: "run",
      },
    ],
    ...changes,
  };
}

function applyPreview(number: number, skip: readonly string[]): ApplyPreview {
  return {
    preview: number,
    confirm: skip.includes("00000000000000b2") ? "Apply: fix 1" : "Apply: fix 1, dismiss 1",
    dismissals: skip.includes("00000000000000b2")
      ? []
      : [
          {
            key: "00000000000000b2",
            name: "zlib 1.3",
            target: "This Mac",
            reason: "the affected function is not built",
          },
        ],
    runs: [
      {
        destination: "this Mac",
        agent: "claude",
        items: [
          {
            key: "00000000000000a1",
            name: "openssl 3.0.1",
            summary: "Upgrade openssl",
            steps: ["Check nothing pins openssl"],
            commands: ["brew upgrade openssl"],
          },
        ],
        notes: [],
      },
    ],
  };
}

describe("the review's plan", () => {
  it("opens from the main view, shows every fix it runs, and applies the plan shown", async () => {
    shown = { ...two(), plan: plan() };
    let asked = 0;
    answer({
      plan_preview: (args) => applyPreview(++asked, (args as { skip: string[] }).skip),
      fix: () => null,
    });
    render(() => <App />);
    fireEvent.click(await screen.findByText("Plan ready: fix 1, dismiss 1"));
    expect(await screen.findByText("Fix 1, dismiss 1, leave 1: a major upgrade.")).toBeTruthy();
    for (const [group, name, reason] of [
      ["Fix", "openssl 3.0.1", "3.0.1 is in range; 3.0.15 fixes it"],
      ["Dismiss", "zlib 1.3", "the affected function is not built"],
      ["Left for you", "lodash 3.10", "a major upgrade"],
    ] as const) {
      const list = screen.getByRole("list", { name: group });
      expect(within(list).getByText(name)).toBeTruthy();
      expect(within(list).getByText(reason)).toBeTruthy();
    }
    // What is left for the user has no tick: approving never touches it.
    expect(screen.queryByLabelText("Left for you lodash 3.10")).toBeNull();
    expect(invoke).toHaveBeenCalledWith("plan_preview", { skip: [] });
    expect(await screen.findByLabelText("Commands for openssl 3.0.1")).toBeTruthy();
    expect(screen.getByText("Check nothing pins openssl")).toBeTruthy();

    // Unticking asks Rust again, and the button runs the newer preview.
    fireEvent.click(screen.getByLabelText("Dismiss zlib 1.3"));
    expect(invoke).toHaveBeenLastCalledWith("plan_preview", { skip: ["00000000000000b2"] });
    fireEvent.click(await screen.findByText("Apply: fix 1"));
    expect(invoke).toHaveBeenCalledWith("fix", { preview: 2 });
    expect((screen.getByText("Apply: fix 1") as HTMLButtonElement).disabled).toBe(true);
  });

  it("cannot apply a plan a sweep overtook, and reviews again", async () => {
    shown = { ...two(), plan: plan({ stale: true }) };
    answer({ review_now: () => null });
    render(() => <App />);
    fireEvent.click(await screen.findByText("Plan out of date"));
    expect(await screen.findByText(/A sweep ran since this review/)).toBeTruthy();
    expect(invoke).not.toHaveBeenCalledWith("plan_preview", expect.anything());
    expect(screen.queryByLabelText("Fix openssl 3.0.1")).toBeNull();
    expect(screen.queryByText(/^Apply/)).toBeNull();
    fireEvent.click(screen.getByText("Review again"));
    expect(invoke).toHaveBeenCalledWith("review_now");
  });

  it("starts from the main view's card, not the menu", async () => {
    shown = two();
    answer({ review_now: () => null });
    render(() => <App />);
    fireEvent.click(await screen.findByRole("button", { name: /^Review what is open/ }));
    expect(invoke).toHaveBeenCalledWith("review_now");
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.queryByRole("menuitem", { name: "Review what is open" })).toBeNull();
  });

  it("has no review card with nothing open, or with a plan waiting", async () => {
    shown = { ...two(), plan: plan() };
    answer();
    render(() => <App />);
    expect(await screen.findByText("Plan ready: fix 1, dismiss 1")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /^Review what is open/ })).toBeNull();
  });

  it("shows a running review's progress in the main view and behind it, and cancels it", async () => {
    // A minute into a review expected to take two, with its agent running from 5%.
    const started = new Date(Date.now() - 60_000).toISOString();
    shown = {
      ...two(),
      busy: true,
      status: {
        state: "reviewing",
        step: "claude is reviewing 2 items",
        percent: 5,
        open_ended: true,
        expected_secs: 120,
        stopping: false,
        started,
        step_started: started,
      },
    };
    answer({ cancel_sweep: () => null });
    render(() => <App />);
    const bar = await screen.findByRole("progressbar", { name: "Review progress" });
    const width = Number.parseFloat(bar.querySelector("i")?.style.width ?? "");
    expect(width).toBeGreaterThanOrEqual(47);
    expect(width).toBeLessThan(50);
    expect(screen.getByText("reviewing what is open")).toBeTruthy();
    expect(screen.getByText(/^claude is reviewing 2 items · started 1 min ago$/)).toBeTruthy();
    const count = screen.getByTitle("Show details");
    expect(within(count).getByText("reviewing")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /^Review what is open/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(invoke).toHaveBeenCalledWith("cancel_sweep");

    fireEvent.click(count);
    expect(await screen.findByRole("progressbar", { name: "Review progress" })).toBeTruthy();
    expect(
      screen.getByText("claude is reviewing 2 items", { selector: ".step-name" }),
    ).toBeTruthy();
  });
});
