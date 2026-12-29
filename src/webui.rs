//! C12 — the **web console**.
//!
//! The third face of the same appliance, beside the CLI and the REST API. It
//! invents no endpoint and holds no state of its own: every panel is a `show`
//! the CLI also prints, and every change is the *same command* an operator would
//! type, sent to `POST /api/v1/configure`.
//!
//! ## Operated, not typed into
//!
//! Every control here is a native one — a select over the zones that exist, an
//! action badge, a labelled field — and there is no command box, no command
//! preview and no raw-path editor. An operator configures the appliance by
//! working the objects it has.
//!
//! Underneath, a change still reaches the box as the commands the CLI accepts.
//! That is not a shortcut: it is what puts a clicked edit through the same
//! parser, the same validators, the same refusals and the same commit warnings
//! as a typed one, and it is why the console can never do something the CLI
//! cannot. A form that assembled a configuration document instead would be a
//! second description of the config model, free to drift from the first.
//!
//! The pending panel therefore lists **what will change**, in words. The
//! commands are transport, and transport is not an interface.
//!
//! ## Staged, like the appliance itself
//!
//! Edits are a candidate, not a change: a form stages, the header counts, and
//! nothing reaches the box until Apply — or Discard drops it. That mirrors the
//! CLI's own candidate-and-commit model, and it is why deleting an object does
//! not ask for confirmation: a delete is a pending line you can still remove.
//!
//! ## One file, nothing fetched
//!
//! A single self-contained document: the React management views, their CSS and
//! the existing CLI-backed settings shell are embedded into the binary. No CDN,
//! font service or external asset host is needed. An appliance must work on an
//! isolated network. Charts use the counters the box already reports; the live
//! React chart uses SVG and the existing history view uses canvas.
//!
//! ## The design system, inlined
//!
//! The look is Velstra's own: the palette, type scale, spacing grid, radii and
//! elevation are its tokens, copied in rather than imported for the reason
//! above. The source system is dark only; the light ramp further down is this
//! console's own derivation, re-pointing the semantic tokens and nothing else,
//! because an enterprise console is used in daylight beside other documents.
//! (An earlier version of this header said no light ramp would be invented —
//! that predates the block that invented one.)
//!
//! The typefaces diverge the other way since the 2026-08 smoothing pass: the
//! *platform's* face leads every stack and the system's named faces (Space
//! Grotesk, IBM Plex Sans, JetBrains Mono) are fallbacks. They used to lead —
//! exact on a workstation that had them, rougher everywhere else, since a
//! third-party face is not tuned for the local rasteriser the way the
//! platform's own is. Nothing is embedded and nothing is fetched, by the same
//! rule as everything else on the page.
//!
//! ## The token never touches disk
//!
//! The page itself is public — markup with no data in it, and a sign-in form
//! that cannot be reached is not a sign-in form. Every byte of data behind it
//! needs the same bearer token the API requires, held in `sessionStorage` so it
//! is gone when the tab closes: an appliance token has no business outliving the
//! session on a shared machine.

/// The tab icon, served at `/favicon.ico` — a 16×16 PNG, a few dozen bytes.
///
/// Browsers ask for it on every load whether the page names one or not, and
/// a console with none answered every load with a 404 that landed in the API
/// log and the browser console. Served as bytes rather than named by a
/// `<link>`: the page stays self-contained, and a `<link>` is exactly what
/// [`tests::the_page_is_self_contained`] refuses.
pub const FAVICON_PNG: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 16, 0, 0, 0, 16, 8, 6,
    0, 0, 0, 31, 243, 255, 97, 0, 0, 0, 39, 73, 68, 65, 84, 120, 218, 99, 96, 160, 22, 144, 207,
    239, 254, 79, 10, 30, 53, 96, 212, 0, 218, 24, 64, 138, 33, 20, 37, 105, 138, 242, 5, 69, 153,
    139, 129, 86, 0, 0, 75, 73, 53, 240, 89, 14, 85, 95, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96,
    130,
];

/// A read-only view: a title and the `show` path behind it.
///
/// Grouped, because a flat list of thirty panels is a list nobody reads. The
/// groups are the operator's own vocabulary — what is being filtered, what is
/// being translated, what is being routed — not the source layout.
pub const PANELS: &[(&str, &[(&str, &str)])] = &[
    (
        "Firewall",
        &[
            ("Overview", "/api/v1/show/firewall"),
            ("Counters", "/api/v1/show/firewall/statistics"),
            ("Connections", "/api/v1/show/firewall/flows"),
            ("Top talkers", "/api/v1/show/firewall/top"),
        ],
    ),
    (
        "NAT",
        &[
            ("Rules", "/api/v1/show/nat"),
            ("Load balancer", "/api/v1/show/load-balancer"),
        ],
    ),
    (
        "Network",
        &[
            ("Interfaces", "/api/v1/show/interfaces"),
            ("Routes", "/api/v1/show/ip/route"),
            ("Neighbours", "/api/v1/show/arp"),
            ("DHCP leases", "/api/v1/show/dhcp/leases"),
        ],
    ),
    (
        "Routing",
        &[
            ("BGP", "/api/v1/show/ip/bgp"),
            ("OSPF", "/api/v1/show/ip/ospf/neighbors"),
            ("VRRP", "/api/v1/show/vrrp"),
            ("BFD", "/api/v1/show/bfd"),
        ],
    ),
    (
        "Security",
        &[
            ("Intrusion detection", "/api/v1/show/ids"),
            ("Alerts", "/api/v1/show/ids/alerts"),
            ("Run-time blocks", "/api/v1/show/ids/blocks"),
            ("Certificates", "/api/v1/show/pki"),
            ("VPN", "/api/v1/show/vpn"),
        ],
    ),
    (
        "Diagnostics",
        &[
            ("Data-plane log", "/api/v1/show/log/velstra"),
            ("Routing log", "/api/v1/show/log/wren"),
            ("Running config", "/api/v1/show/configuration"),
            ("Version", "/api/v1/show/version"),
        ],
    ),
];

/// The counters the dashboard graphs, and what each one means.
///
/// A chosen few rather than all forty: a wall of sparklines is decoration, and
/// these four answer the questions an operator actually opens a console with —
/// is traffic flowing, is anything being denied, is the box under attack, and is
/// the proxy holding.
pub const GRAPHS: &[(&str, &str)] = &[
    ("rx_packets", "Packets received"),
    ("dropped_rule", "Denied by a rule"),
    ("dropped_blocklist", "Denied by the blocklist"),
    ("synproxy_challenged", "SYNs challenged"),
];

/// The update-channel field only the Enterprise console offers: the channel's
/// entitlement, as `[label, page, CLI path]` the way the settings catalogue
/// records it. A Community appliance has no subscription to enter, so its
/// console neither builds this field nor lists it, and says nothing else about
/// subscriptions either (see `page`). The CLI still accepts the setting in
/// both editions: a saved configuration must keep loading.
const ENTITLEMENT_SETTING: [&str; 3] = [
    "Subscription key",
    "system",
    "update channel <name> subscription-key",
];

/// The settings catalogue this edition's console builds, as the file holds it:
/// a JSON array with one `[label, page, path]` row per line.
///
/// `settings-index.json` is generated from the Community console, the one a
/// plain `cargo build` serves. The Enterprise console builds one field more —
/// the entitlement — so its row is merged in here, in label order, rather than
/// kept in a second generated file that could drift from the first.
fn settings_catalogue() -> String {
    catalogue_for(crate::build_info::ENTERPRISE)
}

fn catalogue_for(enterprise: bool) -> String {
    let generated = include_str!("settings-index.json").trim();
    if !enterprise {
        return generated.to_string();
    }
    let body = generated
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_default();
    let mut rows: Vec<&str> = body
        .lines()
        .map(|line| line.trim().trim_end_matches(','))
        .filter(|line| !line.is_empty())
        .collect();
    let added = serde_json::to_string(&ENTITLEMENT_SETTING).unwrap_or_default();
    if !rows.contains(&added.as_str()) {
        let label = ENTITLEMENT_SETTING[0].to_ascii_lowercase();
        let at = rows
            .iter()
            .position(|row| {
                serde_json::from_str::<[String; 3]>(row)
                    .is_ok_and(|[l, _, _]| l.to_ascii_lowercase() > label)
            })
            .unwrap_or(rows.len());
        rows.insert(at, &added);
    }
    format!("[\n{}\n]", rows.join(",\n"))
}

/// What each console field is for, in the CLI's own words.
///
/// Every keyword the grammar offers carries the one-line description the CLI
/// prints at `?`. The console's fields are those same keywords, so the help a
/// field shows is looked up here rather than written a second time: a console
/// that explained a setting differently from the CLI would be two manuals to
/// keep in step, and a field added to both gets its explanation for nothing.
///
/// Keyed by the setting's path with every freeform word (an interface's name, a
/// neighbour's address, a rule's sequence) replaced by `*`, which is how the
/// page finds the entry for whatever object it happens to be editing.
fn field_help() -> std::collections::BTreeMap<String, String> {
    let entries: Vec<[String; 3]> = serde_json::from_str(&settings_catalogue()).unwrap_or_default();
    let mut help = std::collections::BTreeMap::new();
    for [_label, _place, path] in &entries {
        let words: Vec<&str> = path.split_whitespace().collect();
        let mut tokens: Vec<&str> = vec!["set"];
        let mut shape: Vec<&str> = Vec::new();
        for (i, word) in words.iter().enumerate() {
            let offered = crate::repl::candidates(&tokens);
            match offered.iter().find(|(keyword, _)| keyword == word) {
                Some((_, described)) => {
                    shape.push(word);
                    tokens.push(word);
                    if i + 1 == words.len() {
                        let text = tidy_help(described);
                        if !text.is_empty() {
                            help.insert(shape.join(" "), text);
                        }
                    }
                }
                // Not a keyword here: an object's own name.
                None => {
                    shape.push("*");
                    tokens.push(if word.starts_with('<') { "x" } else { word });
                }
            }
        }
    }
    help
}

/// A completion description, as the line under a field. Left in the CLI's own
/// lower-case voice — the hints beside it are written the same way, and a
/// capital would turn `tcp / udp` or `cake (shaper+AQM)` into words they are
/// not — but without the `(true|false)` a switch already says by being one.
fn tidy_help(described: &str) -> String {
    let mut text = described.trim();
    for tail in ["(true|false)", "(true/false)", "(bool)"] {
        if let Some(rest) = text.strip_suffix(tail) {
            text = rest.trim_end();
        }
    }
    // "(true|false; default true)" keeps the half that is news.
    text.replace("(true|false; ", "(")
        .replace("(true|false, ", "(")
}

/// A JSON value as a literal inside the page's script. The script is scanned
/// by guards that read `name(` as a call and `=>` as a function, and the page
/// may not mention an outside URL, so the characters those look for are
/// written as escapes — the string the browser sees is unchanged.
fn script_literal(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "{}".into())
        .replace('(', "\\u0028")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('$', "\\u0024")
        .replace("//", "\\u002f\\u002f")
}

/// The console, as one document.
pub fn page() -> String {
    let nav: String = PANELS
        .iter()
        .map(|(group, items)| {
            let entries: String = items
                .iter()
                .map(|(title, path)| format!("      {{ t: {title:?}, p: {path:?} }},\n"))
                .collect();
            format!("  {{ g: {group:?}, items: [\n{entries}  ] }},\n")
        })
        .collect();
    let graphs: String = GRAPHS
        .iter()
        .map(|(counter, label)| format!("  {{ c: {counter:?}, l: {label:?} }},\n"))
        .collect();
    // The light ramp, written once and applied twice — once for the system
    // preference, once for an explicit choice. A media query cannot join a
    // selector list, and a second hand-kept copy is exactly how the two
    // appearances drift apart, so the copy is made here instead.
    let light = r#"
      color-scheme: light;

      --bg-app: #f8fafc; --surface: #ffffff;
      --surface-raised: #ffffff; --surface-sunken: #f1f5f9;
      --surface-hover: #eef2f7;
      /* The rail stays a shade off the page in both appearances: a console
         reads as navigation-plus-content, and two identical whites collapse
         that into one sheet. */
      --sidebar-bg: #f1f5f9;
      --text-strong: #0f172a; --text-body: #1e293b;
      --text-muted: #64748b; --text-faint: #94a3b8;
      --border: #e2e8f0; --border-strong: #cbd5e1;
      --border-subtle: rgba(15,23,42,.07);
      /* The accent darkens on white so a link and a focus ring still pass AA
         at 4.5:1; the dark ramp's lighter cyan would not. */
      --brand: #1f7fa8; --brand-hover: #186a8e;
      --brand-active: #145b7a; --focus-ring: #1f7fa8;
      --link: #1f7fa8;
      --green-500: #047857; --amber-500: #b45309; --red-500: #b91c1c;
      --green-300: #047857; --amber-300: #b45309; --red-300: #b91c1c;
      --cyan-500: #1f7fa8; --meter: #94a3b8;
      --product: #b06a00; --product-strong: #8a5200; --product-subtle: #fff4e0;
      --on-brand: #ffffff;

      --shadow-sm: 0 1px 2px rgba(16,24,40,.05);
      --shadow-md: 0 6px 16px rgba(16,24,40,.08);
      --shadow-lg: 0 18px 44px rgba(16,24,40,.14);
      --edge-top: inset 0 1px 0 rgba(255,255,255,.9);
      --glow-focus: 0 0 0 3px rgba(58,114,230,.22);
      --wash: radial-gradient(1100px 460px at 78% -12%, rgba(58,114,230,.10), transparent 62%);
"#;
    let management_js = include_str!("management.js");
    let management_css = include_str!("../ui/dist/management.css");
    let react_js = include_str!("../ui/dist/management.js");
    let max_port_range = crate::config::MAX_PORT_RANGE;
    // Every setting a console mask offers, with the page that holds it: what
    // lets "mtu" or "hostname" be found by name. Generated from the masks the
    // console really builds (`tests/console/settings-index.mjs`), never typed —
    // a hand-kept list beside the forms is a list that drifts from them.
    let settings_index = settings_catalogue();
    let field_help = script_literal(&field_help());
    // One list with the redaction, plus what only the console hides: the peer's
    // identity document.
    let secrets: Vec<&str> = [crate::redact::SECRET_FIELDS, crate::redact::SECRET_LISTS]
        .concat()
        .into_iter()
        .chain(["peer-identity"])
        .collect();
    let secrets = script_literal(&secrets);
    // Subscriptions exist only in the Enterprise edition. The Community console
    // carries none of their surfaces — not the card, the explanation, the
    // channel field, nor the word in a hint or a placeholder — instead of
    // showing an operator controls for something the edition does not sell.
    let enterprise = crate::build_info::ENTERPRISE;
    let edition = if enterprise {
        "enterprise"
    } else {
        "community"
    };
    let (subscription_details, subscription_card, subscription_show) = if enterprise {
        (
            "\n      <details class=\"ledemore\"><summary>Details</summary><p>Subscriptions gate updates, not features; expiry stops new downloads without changing the running appliance.</p></details>",
            "\n      <div class=\"card\"><h3>Subscription</h3><pre class=\"out\" id=\"subshow\">…</pre></div>",
            "\n  await showInto(\"subshow\", \"/api/v1/show/subscription\");",
        )
    } else {
        ("", "", "")
    };
    // Its catalogue row is `ENTITLEMENT_SETTING`; the browser suite's catalogue
    // check (`workflow.mjs`) fails if the mask and the row disagree. The key
    // stays in SECRETS in both editions: the CLI accepts it in both, so a
    // Community operator can still type one, and it must never be echoed.
    let entitlement_field = if enterprise {
        "\n  [\"subscription-key\", \"Subscription key\"],"
    } else {
        ""
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel</title>
<style>
  /* ======================================================================
     Velstra design system — tokens, inlined.

     The console is one self-contained document, so the tokens live here
     rather than behind a linked stylesheet: an appliance is expected to work on an
     isolated network, and a stylesheet it cannot fetch is a console that
     renders as unstyled text at the worst possible moment.

     The families below name the design system's faces first and fall back to
     the system stack, because for the same reason no webfont can be fetched
     and none is embedded — a display face is not worth several hundred
     kilobytes in a page an operator opens during an incident. On a
     workstation that has them installed the console renders exactly as
     designed; everywhere else the palette, scale and rhythm still carry it.

     The dark ramp is the system's and is the default. A light one is derived
     below, because an operations console is used in daylight beside other
     documents and most operators' systems ask for one — it re-points the
     semantic tokens only, never the components.
     ====================================================================== */
  :root {{
    color-scheme: dark;

    --ink-950: #080c11; --ink-900: #0b0f14; --ink-850: #10161d;
    --ink-800: #141a22; --ink-700: #19212b; --ink-600: #1d2630;
    --ink-500: #2a3441; --ink-400: #3a4658; --ink-300: #5c6b80;
    --slate-400: #8b9bb0; --slate-100: #e8edf2; --white: #f4f8fb;

    /* Signal is the interaction colour and nothing else — a cool blue-cyan
       rather than the framework blue it used to be. It marks what answers the
       operator: links, focus, selection, the active view, the one primary
       action. It never means "healthy" and it never fills a utilisation bar. */
    --signal-300: #7cc4e0; --signal-400: #4fb2dc; --signal-500: #2e96c4;
    --signal-600: #2179a1; --signal-900: #0f2c3a;
    --sentinel-500: #f59e0b; --sentinel-600: #d18509; --sentinel-900: #45260a;

    --green-500: #10b981; --amber-500: #f59e0b; --red-500: #ef4444;
    /* The same three at text weight: a coloured word needs more lightness on a
       dark surface than the dot beside it. */
    --green-300: #34d399; --amber-300: #fbbf24; --red-300: #f87171;
    --cyan-500: #2e96c4;

    /* Utilisation is information, not interaction: its bar stays neutral and
       only takes a status colour near or at a limit. */
    --meter: #55647a;

    --bg-app: var(--ink-900); --surface: var(--ink-800);
    --surface-raised: var(--ink-700); --surface-sunken: var(--ink-850);
    --surface-hover: var(--ink-600); --sidebar-bg: var(--ink-950);
    /* What text sits on a filled brand button, named rather than assumed: the
       dark ramp wants near-black on blue, the light one wants white. */
    --on-brand: var(--ink-950);
    --text-strong: var(--white); --text-body: var(--slate-100);
    --text-muted: var(--slate-400); --text-faint: var(--ink-300);
    --border: var(--ink-500); --border-strong: var(--ink-400);
    --border-subtle: var(--ink-600);
    --brand: var(--signal-500); --brand-hover: var(--signal-400);
    --brand-active: var(--signal-600); --focus-ring: var(--signal-400);
    --link: var(--signal-400);
    --status-up: var(--green-500); --status-down: var(--red-500);
    --status-warn: var(--amber-500); --status-info: var(--cyan-500);

    /* Sentinel is the product this console belongs to, so its amber is the
       accent that marks state and identity; signal blue stays the action
       colour. Two roles, never interchanged. */
    --product: var(--sentinel-500);
    --product-strong: var(--sentinel-600);
    --product-subtle: var(--sentinel-900);

    /* The platform's own face first. Every OS ships one that is tuned for
       its rasteriser — optical sizing, hinting, the lot — and a third-party
       face that happens to be installed renders *rougher* than the system one,
       not more designed. The named faces stay as fallbacks for a system whose
       default is genuinely poor. */
    --font-display: system-ui, -apple-system, "Space Grotesk", "Segoe UI", sans-serif;
    --font-sans: system-ui, -apple-system, "IBM Plex Sans", "Segoe UI", sans-serif;
    --font-mono: "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
    --fw-regular: 400; --fw-medium: 500; --fw-semibold: 600;
    --text-2xs: .6875rem; --text-xs: .75rem; --text-sm: .8125rem;
    --text-base: .9375rem; --text-lg: 1.125rem; --text-xl: 1.5rem;
    /* The stat tiles have asked for this size since they were written; it was
       never defined, the whole `font:` shorthand naming it was silently
       invalid, and every headline number on the dashboard rendered at body
       size. The one figure a tile exists to show was its smallest text. */
    --text-2xl: 1.75rem;
    --leading-tight: 1.1; --leading-snug: 1.28; --leading-normal: 1.55;
    --leading-code: 1.45;
    /* Tracking is a function of size, not one number for the whole page: as
       type grows the counters open up and the letters read too far apart, and
       as it shrinks they close and want a little air. Three steps — display,
       heading, body — plus the caps run, which is a different job. */
    --tracking-display: -.025em; --tracking-tight: -.015em;
    --tracking-body: 0em; --tracking-small: .01em; --tracking-caps: .08em;

    --space-1: .25rem; --space-2: .5rem; --space-3: .75rem; --space-4: 1rem;
    --space-5: 1.25rem; --space-6: 1.5rem; --space-7: 2rem; --space-9: 3rem;
    --sidebar-w: 248px;

    /* The one gutter. Every label on the page — a group heading, the command a
       pane is showing — stands in a margin column of this width, so the page
       has exactly one left edge for labels and one for content. 180 + 28 is
       208, which is also the width the widest ordinary field takes: the
       measure is shared rather than invented twice. */
    --gutter: 180px; --gutter-gap: 28px;

    /* Soft, in one ramp. The structure is still hairlines and space — the
       radii are small enough that nothing reads as a bubble — but a control an
       operator touches all day should not have the corners of a spreadsheet
       cell. Ordered by what a thing is: chips take xs, controls sm, panes md,
       cards lg. (This supersedes the earlier all-square decision on purpose:
       squareness made the console read as a terminal, and a terminal is what
       the CLI is for.) */
    /* Shared console geometry: comfortable controls and clearly grouped surfaces.
       Compact technical tables retain their own density inside these regions. */
    --radius-xs: 4px; --radius-sm: 8px; --radius-md: 10px; --radius-lg: 14px;
    /* The header bar's height, shared with everything that must stop under it
       (the edit drawer, the add drawers). */
    --bar-min-h: 72px; --bar-h: var(--bar-min-h);
    --radius-pill: 999px;

    /* Wider and lighter than before: a shadow is one light source doing its
       job, not an outline drawn in black. */
    --shadow-sm: 0 1px 3px rgba(0,0,0,.28);
    --shadow-md: 0 6px 18px rgba(0,0,0,.32);
    --shadow-lg: 0 18px 44px rgba(0,0,0,.42);
    --edge-top: inset 0 1px 0 rgba(255,255,255,.05);
    --glow-focus: 0 0 0 3px rgba(76,141,255,.35);
    /* A single cool wash behind the shell. Flat charcoal reads as a terminal;
       one light source is what makes a console read as a surface. */
    --wash: radial-gradient(1200px 520px at 82% -14%, rgba(76,141,255,.13), transparent 60%);

    /* Motion, of which this console has deliberately little: an operator sees
       these screens all day, and the rule is that anything opened dozens of
       times a day either moves imperceptibly or not at all. What does move
       borrows its curve rather than inventing one — a hand-rolled bezier is
       how an interface ends up with five nearly identical ones that disagree.
       `--ease-out` is the strong UI ease-out (entering and leaving),
       `--ease-in-out` is for something moving on screen, and hover and colour
       keep the browser's own `ease`, which is what that case wants. */
    --dur-fast: 130ms; --dur-base: 200ms;
    --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
    --ease-in-out: cubic-bezier(0.77, 0, 0.175, 1);
  }}

  /* ======================================================================
     A light ramp, because an operations console is used in daylight and
     alongside documents, and most operators' systems ask for one. The dark
     ramp above stays the default and the identity; this re-points the
     semantic tokens only, so every component below is written once and both
     appearances follow from it — a second set of component rules is how the
     two drift apart.

     Two applications of the same block: the system preference, and the
     operator's explicit choice from the header. An explicit dark choice has
     to beat a light system preference, which is what the :not() is for.
     ====================================================================== */
  @media (prefers-color-scheme: light) {{
    :root:not([data-theme="dark"]) {{ {light} }}
  }}
  :root[data-theme="light"] {{ {light} }}

  *, *::before, *::after {{ box-sizing: border-box; }}
  html {{ -webkit-text-size-adjust: 100%; }}
  body {{
    margin: 0; background: var(--bg-app); color: var(--text-body);
    background-image: var(--wash); background-repeat: no-repeat;
    background-attachment: fixed;
    /* Light-on-dark text blooms; grayscale antialiasing takes the fringing
       off and is most of what "smoother type" turns out to mean. */
    -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale;
    font: var(--fw-regular) var(--text-base)/var(--leading-normal) var(--font-sans);
    -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility;
  }}
  h1, h2, h3 {{
    margin: 0; color: var(--text-strong); font-family: var(--font-display);
    font-weight: var(--fw-semibold); letter-spacing: var(--tracking-body);
    line-height: var(--leading-snug);
  }}
  /* The three headings that are actually larger than the body. Everything else
     called h1/h2/h3 is body-sized or a small-caps rule, and tightening those
     only made them harder to read. */
  aside h1, .bar h2, .section h3 {{ letter-spacing: var(--tracking-tight); }}
  p {{ margin: 0; }}
  code, pre {{
    font-family: var(--font-mono); font-size: var(--text-sm);
    line-height: var(--leading-code);
  }}
  ::selection {{ background: rgba(76,141,255,.4); color: var(--white); }}
  :focus-visible {{ outline: 2px solid var(--focus-ring); outline-offset: 2px; }}

  /* --- shell ------------------------------------------------------------ */
  .app {{ display: grid; grid-template-columns: var(--sidebar-w) 1fr; min-height: 100vh; }}
  @media (max-width: 900px) {{
    .app {{ grid-template-columns: 1fr; }}
    /* Bounded, or forty section entries stand between the operator and the
       page — including the bar that carries the pending-change count. */
    aside {{ position: static !important; height: auto !important; max-height: 45vh; }}
  }}

  aside {{
    background: var(--sidebar-bg); border-right: 1px solid var(--border-subtle);
    position: sticky; top: 0; height: 100vh; overflow-y: auto;
    display: flex; flex-direction: column; gap: var(--space-1);
    padding: var(--space-5) var(--space-3);
  }}
  aside::-webkit-scrollbar {{ width: 10px; }}
  aside::-webkit-scrollbar-thumb {{
    background: color-mix(in srgb, var(--text-faint) 45%, transparent);
    border-radius: var(--radius-pill);
    border: 3px solid transparent; background-clip: content-box;
  }}
  aside h1 {{
    font-size: var(--text-lg); margin: var(--space-1) var(--space-3) var(--space-6);
    display: flex; align-items: center; gap: var(--space-2);
  }}
  /* The product mark: a small amber block, the same device the docs use for
     Sentinel. It is the only decoration in the rail. */
  aside h1::before {{
    content: ""; width: 10px; height: 18px; border-radius: var(--radius-xs);
    background: var(--product); box-shadow: 0 0 18px -2px var(--product);
  }}
  aside .grp {{
    font: var(--fw-medium) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-faint); margin: var(--space-5) var(--space-3) var(--space-2);
  }}
  aside button {{
    display: block; width: 100%; text-align: left; background: none;
    border: 0; color: var(--text-muted); font: inherit; font-size: var(--text-sm);
    padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm);
    cursor: pointer; position: relative;
  }}
  aside button:hover {{ background: var(--surface-hover); color: var(--text-body); }}
  aside button[aria-current="true"] {{
    background: var(--surface-hover); color: var(--text-strong);
  }}
  /* The current view is marked by a rail on its left edge rather than a fill,
     so the eye finds it without the sidebar turning into a block of colour. */
  aside button[aria-current="true"]::before {{
    content: ""; position: absolute; left: 0; top: 0; bottom: 0;
    width: 3px; background: var(--brand);
  }}

  main {{ padding: 0 var(--space-7) var(--space-9); max-width: 84rem; min-width: 0; }}

  /* The app bar. It stays put while the page scrolls, because the two things
     it carries — which appliance is being driven, and whether there are
     changes waiting to be applied — are the two things that must never scroll
     away from an operator mid-edit. */
  .bar {{
    position: sticky; top: 0; z-index: 20;
    display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap;
    margin: 0 calc(-1 * var(--space-7)) var(--space-5);
    min-height: var(--bar-min-h); box-sizing: border-box;
    padding: var(--space-2) var(--space-7);
    border-bottom: 1px solid var(--border-subtle);
    /* Opaque, like every non-floating surface: content scrolls up to an edge,
       not into a blur. */
    background: var(--bg-app);
  }}
  .bar h2 {{ font-size: var(--text-lg); }}
  .iconbtn {{
    display: grid; place-items: center; width: 32px; height: 32px; flex: none;
    padding: 0; border-radius: var(--radius-sm); cursor: pointer;
    border: 1px solid var(--border-strong); background: var(--surface-raised);
    color: var(--text-muted);
  }}
  .iconbtn svg {{ width: 15px; height: 15px; }}
  .iconbtn:hover {{ color: var(--text-strong); background: var(--surface-hover); }}

  /* A page header per view: what this page is, one line saying what it is for,
     and the actions that belong to it. Toolbars alone left every screen looking
     like a fragment of a form — the difference between a console and a settings
     dialog is that a console tells you where you are. */
  .page {{
    display: flex; align-items: flex-start; gap: var(--space-4); flex-wrap: wrap;
    padding: var(--space-2) 0 var(--space-4);
    margin: 0 0 var(--space-2);
    border-bottom: 1px solid var(--border-strong);
  }}
  .page .headtext {{ flex: 1 1 26rem; min-width: 0; }}
  .page h2 {{
    font: var(--fw-semibold) 1.5rem/var(--leading-tight) var(--font-display);
    letter-spacing: var(--tracking-display);
    margin: 0 0 var(--space-2);
  }}
  /* Tables are read, not admired: a sticky header so the columns stay named
     while scrolling, tabular numerals so figures line up, and a hairline
     between rows instead of zebra stripes, which fight the status colours. */
  table {{ width: 100%; border-collapse: collapse; font-size: var(--text-sm); }}
  table th {{
    position: sticky; top: 0; z-index: 1;
    background: var(--surface); text-align: left;
    font: var(--fw-medium) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted);
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border);
  }}
  table td {{
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-subtle);
    font-variant-numeric: tabular-nums;
  }}
  table tr:last-child td {{ border-bottom: 0; }}
  table tbody tr:hover {{ background: var(--surface-sunken); }}

  /* A dot carries state faster than a word, and keeps the word for what the
     state is about. */
  .dot {{
    width: 7px; height: 7px; border-radius: 50%; display: inline-block;
    margin-right: var(--space-2); flex: none;
    background: var(--text-faint);
  }}
  .dot.up {{ background: var(--status-up); box-shadow: 0 0 0 3px color-mix(in srgb, var(--status-up) 20%, transparent); }}
  .dot.down {{ background: var(--status-down); box-shadow: 0 0 0 3px color-mix(in srgb, var(--status-down) 20%, transparent); }}
  .dot.warn {{ background: var(--status-warn); box-shadow: 0 0 0 3px color-mix(in srgb, var(--status-warn) 20%, transparent); }}

  .page p {{
    margin: 0; color: var(--text-muted); font-size: var(--text-sm);
    max-width: 66ch;
  }}
  /* The active item gets a rail rather than only a fill: at a glance down a
     long sidebar the eye finds an edge faster than a background. */
  /* A bar flush with the edge and a change of weight, not a rounded fill: at a
     glance down sixty entries the eye finds an edge faster than a background,
     and a pill floating inside the rail reads as a control rather than as
     "you are here". */
  aside button.on {{
    position: relative; background: var(--surface-hover); color: var(--text-strong);
    font-weight: var(--fw-semibold);
  }}
  aside button.on::before {{
    content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 3px;
    background: var(--brand);
  }}

  .spacer {{ margin-left: auto; }}

  /* A live state is a dot and a coloured word, not a framed tablet: a page of
     bordered pills turns into a field of ornaments and the one DOWN that
     matters stops standing out. The dot keeps colour from being the only
     channel; the word carries the meaning. */
  .pill {{
    display: inline-flex; align-items: center; gap: var(--space-2);
    font: var(--fw-medium) var(--text-xs)/1.6 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted); white-space: nowrap;
  }}
  .pill::before {{
    content: ""; width: 7px; height: 7px; border-radius: var(--radius-pill);
    background: var(--text-faint); flex: none;
  }}
  /* The resting state whispers — no dot, no frame, just faint text. */
  .pill.busy {{ color: var(--amber-300, #d9a441); }}
  .pill.busy::before {{ background: currentColor; animation: pulse 1.2s var(--ease-out) infinite; }}
  /* Work in progress: a spinner beside the verb. The verb is what says it;
     the spinner is what keeps saying it while nothing else on screen moves. */
  .btn.busy {{ position: relative; padding-right: 2.2em; }}
  .btn.busy::after {{
    content: ""; position: absolute; right: .7em; top: 50%; width: .9em; height: .9em;
    margin-top: -.45em; border-radius: 50%;
    border: 2px solid currentColor; border-right-color: transparent;
    animation: spin .8s linear infinite;
  }}
  @keyframes pulse {{ 0%, 100% {{ opacity: 1; }} 50% {{ opacity: .35; }} }}
  @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
  @media (prefers-reduced-motion: reduce) {{
    .pill.busy::before {{ animation: none; }}
    .btn.busy::after {{ animation-duration: 2s; }}
  }}
  .pill.rest {{ color: var(--text-faint); }}
  .pill.rest::before {{ display: none; }}
  .pill.up, .pill.ok {{ color: var(--green-300); }}
  .pill.up::before, .pill.ok::before {{ background: var(--status-up); }}
  .pill.down {{ color: var(--red-300); }}
  .pill.down::before {{ background: var(--status-down); }}

  /* --- surfaces --------------------------------------------------------- */
  .card {{
    border: 1px solid var(--border); border-radius: var(--radius-lg);
    background: var(--surface);
    padding: var(--space-5); margin: 0 0 var(--space-4);
  }}
  .card > h3 {{
    font: var(--fw-semibold) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted); margin: 0 0 var(--space-3);
  }}
  /* auto-fill, not auto-fit: two service tiles beside four counters stretched
     to half the page each and stopped reading as the same kind of thing. An
     empty column is better than a tile the width of a paragraph. */
  /* Like .stats: one bordered strip whose cells share dividers, not a grid of
     floating tiles. The dashboard's daemon states and counters are readings on
     one instrument, and the border belongs to the instrument. */
  .cards {{
    display: flex; flex-wrap: wrap; margin-bottom: var(--space-4);
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-lg); overflow: hidden;
  }}
  .cards:empty {{ display: none; }}
  .cards .kpi {{
    border: 0; border-right: 1px solid var(--border-subtle); border-radius: 0;
    flex: 1 1 11rem; padding: var(--space-3) var(--space-4);
  }}
  .cards .kpi:last-child {{ border-right: 0; }}
  .cards .kpi:hover {{ border-color: var(--border-subtle); }}
  .metric {{
    font: var(--fw-semibold) var(--text-lg)/var(--leading-tight) var(--font-sans);
    font-variant-numeric: tabular-nums; color: var(--text-strong);
  }}
  .metric small {{
    font: var(--fw-regular) var(--text-xs)/1.2 var(--font-mono);
    color: var(--text-muted); margin-left: var(--space-2);
  }}
  .metric.ok {{ color: var(--status-up); }}
  .metric.err {{ color: var(--status-down); }}
  canvas {{ width: 100%; height: 48px; display: block; margin-top: var(--space-2); }}

  /* A pane that scrolls sideways gets a thin bar, not the browser's gutter
     furniture — the stub under the interfaces table was the heaviest line in
     its card. Firefox first, then the WebKit parts. */
  pre.out, .tblwrap, .scroll-x {{
    scrollbar-width: thin;
    scrollbar-color: var(--ink-400) transparent;
  }}
  pre.out::-webkit-scrollbar, .tblwrap::-webkit-scrollbar,
  .scroll-x::-webkit-scrollbar {{ height: 6px; width: 6px; }}
  pre.out::-webkit-scrollbar-thumb, .tblwrap::-webkit-scrollbar-thumb,
  .scroll-x::-webkit-scrollbar-thumb {{
    background: var(--ink-400); border-radius: var(--radius-pill);
  }}
  pre.out::-webkit-scrollbar-track, .tblwrap::-webkit-scrollbar-track,
  .scroll-x::-webkit-scrollbar-track {{ background: transparent; }}

  pre.out {{
    margin: 0; overflow: auto; max-height: 32rem; white-space: pre;
    background: var(--surface-sunken); border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm); padding: var(--space-3);
    color: var(--text-body);
  }}

  /* --- data ------------------------------------------------------------- */
  table {{ border-collapse: collapse; width: 100%; font-size: var(--text-sm); }}
  th, td {{
    text-align: left; padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-subtle); vertical-align: middle;
  }}
  th {{
    font: var(--fw-semibold) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-faint); border-bottom-color: var(--border-strong);
    white-space: nowrap;
  }}
  tbody tr:hover, tr:hover {{ background: var(--surface-raised); }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; font-family: var(--font-mono); }}
  /* A value that is a sentence — the image identity, a list of addresses —
     is prose, and right-aligned wrapped prose is unreadable in exact
     proportion to its importance. Numerals keep `num`; words get this. */
  td.val {{
    font-family: var(--font-mono); font-size: var(--text-sm);
    text-align: left; overflow-wrap: anywhere; color: var(--text-body);
  }}
  /* pre-line keeps one address per line; `anywhere` stays on so an address
     longer than the column still breaks instead of dragging a scrollbar in —
     between the two, a break inside one address is the rarer event. */
  td.val.lines {{ white-space: pre-line; }}
  tr.zero td {{ color: var(--text-faint); }}

  /* --- controls --------------------------------------------------------- */
  input, select, textarea, button.btn {{
    font: inherit; font-size: var(--text-sm); color: var(--text-body);
    padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm);
    border: 1px solid var(--border); background: var(--surface-sunken);
    transition: border-color var(--dur-fast) ease, background var(--dur-fast) ease,
                box-shadow var(--dur-fast) ease;
  }}
  input:hover, select:hover, textarea:hover {{ border-color: var(--border-strong); }}
  input, select, textarea {{ width: 100%; min-width: 0; }}
  /* A tick box is not a text field: full width turns it into a stretched box
     with its label orphaned on the next line. */
  input[type="checkbox"], input[type="radio"] {{
    width: auto; min-width: 0; accent-color: var(--brand); margin: 0;
  }}
  .check {{
    display: inline-flex; align-items: center; gap: var(--space-2);
    font-size: var(--text-sm); color: var(--text-muted); cursor: pointer;
    margin-bottom: var(--space-3);
  }}
  input:focus, select:focus, textarea:focus {{
    outline: none; border-color: var(--brand); box-shadow: var(--glow-focus);
  }}
  button.btn {{
    cursor: pointer; background: var(--surface-raised); width: auto;
    white-space: nowrap;
    transition: background var(--dur-fast) ease, color var(--dur-fast) ease,
                border-color var(--dur-fast) ease,
                transform var(--dur-fast) var(--ease-out);
  }}
  /* The press is acknowledged on the way DOWN. Feedback that waits for the
     release reads as lag, and this is the one transform the motion rules
     allow everywhere: it happens under the pointer, at the pointer's moment. */
  button.btn:active {{ transform: scale(.97); }}
  @media (prefers-reduced-motion: reduce) {{
    button.btn:active {{ transform: none; }}
  }}
  button.btn:hover {{ background: var(--surface-hover); color: var(--text-strong); }}
  button.primary {{
    background: var(--brand); border-color: var(--brand); color: var(--on-brand);
    font-weight: var(--fw-medium);
  }}
  button.primary:hover {{ background: var(--brand-hover); color: var(--on-brand); }}
  /* Destructive is quiet at rest. A list of forty rules with a red button on
     every row is forty alarms and no information; the label goes red only when
     the pointer or the keyboard is actually on it. */
  button.danger {{ color: var(--text-muted); }}
  button.danger:hover, button.danger:focus-visible {{
    color: var(--status-down); border-color: var(--status-down);
    background: color-mix(in srgb, var(--status-down) 10%, transparent);
  }}

  .row {{ display: flex; gap: var(--space-2); flex-wrap: wrap; align-items: center; }}
  .field {{ display: flex; flex-direction: column; gap: var(--space-1); }}
  .secretfield {{ display: flex; align-items: center; gap: var(--space-2); }}
  .secretfield > input {{ flex: 1; min-width: 0; }}
  .grid2 {{ display: grid; gap: var(--space-3); grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); }}
  /* The settings masks. Without this every panel was one column of full-width
     inputs — a form the length of the protocol rather than a page of it. */
  /* Fixed tracks, not stretched ones: with `1fr` two fields on a wide page sat
     half a screen apart with their inputs marooned at 208px inside a 528px
     cell. A column is the width of the thing in it, and the row ends where the
     fields end. */
  .grid {{
    display: grid; gap: var(--space-4) var(--space-5); align-items: start;
    grid-template-columns: repeat(auto-fill, 232px);
  }}
  @media (max-width: 620px) {{
    .grid {{ grid-template-columns: minmax(0, 1fr); }}
  }}
  /* A utility has to beat the component it is put on: `.staged` and `.addpanel`
     set `display` themselves, are defined further down, and so quietly won —
     which left the pending-changes card and every add panel on screen with
     nothing in them. */
  .hidden {{ display: none !important; }}
  /* The field that has to be filled, said where it is rather than only in the
     refusal you get after pressing the button. */
  /* A value the console can produce for you, offered beside the label. */
  /* A set of choices, ticked. */
  /* Each choice is its own control rather than a row of ticks inside a box:
     a bordered box holding bordered nothing is a frame around a frame, and the
     chips read as the pickable things they are. */
  .pick {{ display: flex; flex-wrap: wrap; gap: var(--space-2); }}
  .pickone {{
    display: inline-flex; align-items: center; gap: var(--space-2);
    min-height: 38px; box-sizing: border-box;
    padding: var(--space-1) var(--space-3);
    border: 1px solid var(--border-strong); border-radius: var(--radius-sm);
    background: var(--surface-sunken); color: var(--text-muted);
    font: var(--fw-regular) var(--text-sm)/1.7 var(--font-mono); cursor: pointer;
  }}
  .pickone:hover {{ border-color: var(--border-strong); color: var(--text-body); }}
  .pickone:has(input:checked) {{
    color: var(--text-strong); border-color: var(--brand);
    background: color-mix(in srgb, var(--brand) 10%, transparent);
  }}
  /* A setting with two states and the condition of not having been set.
     Unset is deliberately inert — a hairline track, the knob at rest, no fill —
     because "off" is a decision somebody made and "not set" is not, and a
     control that draws them the same way is a control that lies about which
     one is in front of you. */
  .switch {{ display: inline-flex; align-items: center; gap: var(--space-2); min-height: 38px; flex-wrap: wrap; }}
  /* The value, kept out of sight: one control to operate, one value to read.
     `display: none` rather than a clipped box, so it is out of the tab order
     and the accessibility tree without being told to be, and so anything that
     walks the page for controls finds the switch and not a second one behind
     it. A hidden `<select>` still answers to `.value`, which is all this is. */
  .switch .carrier {{ display: none; }}
  .knob {{
    position: relative; flex: none; width: 34px; height: 20px; padding: 0;
    border: 1px solid var(--border-strong); border-radius: var(--radius-pill);
    background: var(--surface-sunken); cursor: pointer;
    transition: background var(--dur-fast) ease, border-color var(--dur-fast) ease;
  }}
  .knob::after {{
    content: ""; position: absolute; inset: 2px auto 2px 2px;
    width: 14px; border-radius: var(--radius-pill); background: var(--text-faint);
    transition: transform var(--dur-fast) var(--ease-out),
                background var(--dur-fast) ease;
  }}
  .knob[data-state="unset"] {{ border-style: dashed; }}
  .knob[data-state="false"] {{ border-color: var(--border-strong); }}
  .knob[data-state="false"]::after {{ background: var(--text-muted); }}
  .knob[data-state="true"] {{ background: var(--brand); border-color: var(--brand); }}
  .knob[data-state="true"]::after {{
    background: var(--on-brand); transform: translateX(14px);
  }}
  .knob:hover {{ border-color: var(--brand); }}
  /* One switch carries one decision; the way back to "not set" must be there
     without adding a second bordered control beside every one of them. */
  .switch .suggest {{ margin-left: 0; border-color: transparent; background: none; }}
  .switch .suggest:hover {{ border-color: var(--brand); background: var(--surface-raised); }}
  .switchstate {{
    font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono);
    color: var(--text-faint); letter-spacing: var(--tracking-small);
    white-space: nowrap;
  }}
  /* A whole number and what it is counted in. The unit rides the value rather
     than the label, so the label can say what the setting is and the box can
     say what the figure means. */
  .num {{ display: inline-flex; align-items: center; gap: var(--space-2); }}
  .unit {{
    font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono);
    color: var(--text-faint); letter-spacing: var(--tracking-small);
    white-space: nowrap;
  }}
  .suggest {{
    margin-left: var(--space-2); padding: 0 var(--space-2);
    border: 1px solid var(--border-strong); border-radius: var(--radius-pill);
    background: var(--surface-raised); color: var(--text-muted); cursor: pointer;
    font: var(--fw-medium) var(--text-2xs)/1.6 var(--font-mono);
    text-transform: none; letter-spacing: 0;
  }}
  .suggest:hover {{ color: var(--text-strong); border-color: var(--brand); }}
  /* A box you type into, with the answers this appliance already holds one
     click away. The `<datalist>` is still there — typing filters it — but a
     datalist shows nothing until somebody types, so the offer was kept only
     for the operator who already knew it was there. The control says so. */
  .combo {{ position: relative; display: inline-flex; align-items: center; gap: var(--space-2); }}
  .combo > .caret {{
    flex: none; padding: var(--space-1) var(--space-2); line-height: 1;
    border: 1px solid var(--border-strong); border-radius: var(--radius-sm);
    background: var(--surface-raised); color: var(--text-muted); cursor: pointer;
    font: var(--fw-medium) var(--text-sm)/1 var(--font-mono);
  }}
  .combo > .caret:hover {{ color: var(--text-strong); border-color: var(--brand); }}
  .combo > .menu {{
    position: absolute; z-index: 5; top: calc(100% + var(--space-1)); left: 0;
    display: flex; flex-direction: column; min-width: 100%; padding: var(--space-1);
    border: 1px solid var(--border-strong); border-radius: var(--radius-sm);
    background: var(--surface-raised); box-shadow: var(--shadow-md);
  }}
  .combo .choice {{
    border: 0; background: none; cursor: pointer; text-align: left;
    padding: var(--space-1) var(--space-2); color: var(--text-body);
    font: var(--fw-regular) var(--text-sm)/1.6 var(--font-mono); white-space: nowrap;
  }}
  .combo .choice:hover {{ background: var(--surface-sunken); color: var(--text-strong); }}
  /* A list with its usual answers under it. The chips sit below the box rather
     than beside it because they are as long as the values they stand for, and
     a row of them squeezed into a column meant for one value wraps to three
     lines that look like a second field. Ticked and unticked are drawn the
     same way a `.pickone` is — the same gesture, so the same appearance. */
  .chips {{ display: flex; flex-direction: column; gap: var(--space-2); align-items: stretch; }}
  .chiprow {{ display: flex; flex-wrap: wrap; gap: var(--space-1); }}
  .chip {{
    padding: var(--space-1) var(--space-2);
    border: 1px solid var(--border); border-radius: var(--radius-sm);
    background: var(--surface-sunken); color: var(--text-muted); cursor: pointer;
    font: var(--fw-regular) var(--text-2xs)/1.5 var(--font-mono);
  }}
  .chip:hover {{ color: var(--text-body); border-color: var(--border-strong); }}
  .chip.on {{
    color: var(--text-strong); border-color: var(--brand);
    background: color-mix(in srgb, var(--brand) 10%, transparent);
  }}
  /* A time of day is a time of day: the platform's own control, sized to what
     it holds, so it does not read as a wide empty box somebody forgot. */
  input[type="time"] {{ font-variant-numeric: tabular-nums; }}
  /* One question asked about several things: the row says what, the column
     says which way, and the control in the cell is the answer. The headers do
     the labelling, so the field inside carries none — a label repeated down
     nine rows is the table's own first column said twice. */
  /* Sized to what it holds, not to the page: a route map name in a box six
     hundred pixels wide is the same mistake as a port in one, and the point of
     the table was to take up less room, not to spread the same sixteen
     controls across more of it. */
  .mtx {{ border-collapse: collapse; width: auto; }}
  .mtx th {{
    padding: var(--space-2) var(--space-3); text-align: left;
    color: var(--text-muted); font: var(--fw-medium) var(--text-xs)/1.4 var(--font-sans);
    letter-spacing: var(--tracking-body);
    border-bottom: 1px solid var(--border);
  }}
  .mtx td {{ padding: var(--space-2) var(--space-3); vertical-align: top; }}
  .mtx tbody tr + tr td, .mtx tbody tr + tr th {{ border-top: 1px solid var(--border); }}
  .mtx th.mtxrow {{
    white-space: nowrap; color: var(--text-body); text-transform: none;
    letter-spacing: normal; border-bottom: 0;
    font: var(--fw-regular) var(--text-sm)/1.6 var(--font-sans);
  }}
  .mtx td .field {{ margin: 0; }}
  .mtx td .field select, .mtx td .field input {{ width: 260px; max-width: 260px; }}
  .mtx td .sub {{ color: var(--text-faint); }}
  .req {{
    margin-left: var(--space-2); color: var(--product-strong);
    font: var(--fw-medium) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
  }}
  .formerr {{ grid-column: 1 / -1; margin: var(--space-2) 0 0; font-size: var(--text-sm); }}
  /* What the value means, under the value. Small and quiet: it is an aid, and
     an aid that competes with the field is a distraction. */
  .hint {{ font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono);
    color: var(--text-faint); letter-spacing: var(--tracking-small);
    /* Wrapping, not truncation: the answer is the whole point, and half a
       range ("10.0.0.0 – 10.255…") is worse than no answer at all. */
    overflow-wrap: anywhere;
  }}
  .hint:empty {{ min-height: 0; }}
  .field-error {{ color: var(--status-down); font-size: var(--text-xs); line-height: 1.4; overflow-wrap: anywhere; }}
  .field [aria-invalid="true"] {{ border-color: var(--status-down); }}
  .pairing-help {{ margin: 0 0 var(--space-4); color: var(--text-muted); font-size: var(--text-sm); }}
  .pairing-help summary {{ cursor: pointer; color: var(--link); padding-block: var(--space-2); }}
  .pairing-help p {{ max-width: 70ch; margin: var(--space-2) 0; line-height: 1.6; }}
  /* A group heading inside a settings mask. It stands in the margin column
     beside its fields rather than across them: a heading row every four fields
     is what turned a protocol's settings into a questionnaire. */
  .fieldgroup {{
    display: block; margin: 0;
    font: var(--fw-semibold) var(--text-xs)/1.35 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted);
    padding-bottom: var(--space-2); border-bottom: 1px solid var(--border-strong);
  }}
  /* The command a pane is showing the output of. */
  .cmd {{
    display: block; margin: 0 0 var(--space-2);
    font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono);
    color: var(--text-faint);
  }}
  .cmd::before {{ content: "$ "; opacity: .6; }}
  button:disabled {{ opacity: .5; cursor: not-allowed; }}
  .err {{ color: var(--status-down); white-space: pre-wrap; }}
  /* The banner carries two kinds of message and they must not look alike: a
     failure is red, a note about what to do next is not. */
  .note {{
    color: var(--text-body); white-space: pre-wrap;
    background: var(--surface-sunken);
    border-left: 3px solid var(--border-strong);
  }}
  #write-boundary, #stack-sync-note, #bootwarn {{ padding: var(--space-3) var(--space-4); margin: 0 0 var(--space-4); }}
  .ok {{ color: var(--status-up); }}

  dialog {{
    border: 1px solid var(--border-strong); border-radius: var(--radius-lg);
    background: var(--surface); color: var(--text-body);
    box-shadow: var(--shadow-lg); padding: var(--space-5) var(--space-6);
    max-width: 48rem; width: calc(100% - var(--space-7));
    /* A dialog is the one thing here that arrives rather than appears: it
       covers the page an operator was reading, and a full-screen surface that
       teleports in reads as a page change. It is also occasional — the answer
       to Apply, or the editor — so it can afford the two hundred milliseconds
       a rail control cannot. Opacity and transform only, no origin (a modal is
       not anchored to what opened it), and it leaves the way it came. */
    opacity: 0; transform: scale(.97);
    transition: opacity var(--dur-base) var(--ease-out),
                transform var(--dur-base) var(--ease-out),
                overlay var(--dur-base) allow-discrete,
                display var(--dur-base) allow-discrete;
  }}
  /* The rule editor holds a whole mask, and a mask is columns. At 48rem it got
     one of them and became a twenty-row questionnaire — the same object the add
     panel lays out four abreast. Wide enough for three, and no wider: a modal
     that fills the screen has stopped being a modal. */
  /* The editor is a drawer from the right edge, not a centred modal: the table
     it edits stays visible behind a light scrim, so the row being changed and
     the form changing it are on screen together. */
  dialog#editor {{
    position: fixed; inset: var(--bar-h) 0 0 auto; margin: 0;
    height: calc(100dvh - var(--bar-h)); max-height: none;
    width: min(46rem, 94vw); max-width: none;
    border: 0; border-left: 1px solid var(--border-strong); border-radius: 0;
    overflow-y: auto;
  }}
  /* The scrim stops where the drawer stops: the bar above stays readable and
     usable, so the pending-changes answer is never behind a veil. */
  dialog#editor::backdrop {{
    background: linear-gradient(to bottom,
      transparent 0, transparent var(--bar-h, 60px),
      rgba(0,0,0,.25) var(--bar-h, 60px));
  }}
  /* Add-forms are the same gesture: a panel that slides in at the right and
     leaves the list it extends readable. The inline edit rows inside tables
     (`.editrow .addpanel`) are exempt — they are the row itself. */
  .card.addpanel:not(.hidden) {{
    position: fixed; top: var(--bar-h); right: 0; bottom: 0; z-index: 15;
    width: min(44rem, 94vw); margin: 0; overflow-y: auto;
    border-radius: 0; border: 0; border-left: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
  }}
  dialog[open] {{ opacity: 1; transform: scale(1); }}
  @starting-style {{ dialog[open] {{ opacity: 0; transform: scale(.97); }} }}
  dialog::backdrop {{
    background: rgba(7,10,16,0);
    transition: background var(--dur-base) var(--ease-out),
                overlay var(--dur-base) allow-discrete,
                display var(--dur-base) allow-discrete;
  }}
  dialog[open]::backdrop {{ background: rgba(7,10,16,.7); }}
  @starting-style {{ dialog[open]::backdrop {{ background: rgba(7,10,16,0); }} }}

  /* The jump palette rides high rather than centred — it is a place to type,
     not a page to read, and a search box anchored near the top is where the
     hand expects it. Padding is nil on the shell so the input can own the top
     edge and the list can scroll under it. */
  dialog#palette {{ max-width: 40rem; margin: 12vh auto auto; padding: 0; overflow: hidden; }}
  #paletteq {{
    width: 100%; box-sizing: border-box; border: 0;
    border-bottom: 1px solid var(--border); background: transparent;
    color: var(--text-body); font: inherit; font-size: 1rem; outline: none;
    padding: var(--space-4) var(--space-5);
  }}
  #palettelist {{
    max-height: 50vh; overflow-y: auto; padding: var(--space-2);
    display: flex; flex-direction: column; gap: 2px;
  }}
  .palitem {{
    display: flex; align-items: baseline; justify-content: space-between;
    gap: var(--space-4); width: 100%; text-align: left; cursor: pointer;
    padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm);
    border: 1px solid transparent; background: transparent; color: var(--text-body);
  }}
  .palitem:hover {{ background: var(--surface-hover); }}
  /* The keyboard's selection, and the one the pointer would land on, are the
     same highlight — arrowing down and hovering are one idea to the operator. */
  .palitem.on {{ background: var(--surface-hover); border-color: var(--border-strong); }}
  .palt {{ font-weight: 500; }}
  .palg {{ color: var(--text-muted); font-size: .82rem; white-space: nowrap; }}
  .palempty {{ color: var(--text-muted); padding: var(--space-3); }}
  /* The hint that the palette exists, sat under the rail's own search. Quiet by
     default — an operator who needs it will find it, and one who does not is not
     asked to read it every time. */
  .palhint {{
    display: flex; align-items: center; justify-content: space-between;
    gap: var(--space-2); width: 100%; cursor: pointer;
    margin-top: var(--space-2); padding: var(--space-2) var(--space-3);
    border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);
    background: transparent; color: var(--text-muted); font: inherit; font-size: .82rem;
  }}
  .palhint:hover {{ background: var(--surface-hover); color: var(--text-body); }}
  .palhint kbd {{
    font: inherit; font-size: .74rem; padding: 1px var(--space-2);
    border: 1px solid var(--border); border-radius: var(--radius-xs);
    background: var(--surface-sunken); color: var(--text-muted);
  }}
  .script {{
    background: var(--surface-sunken); border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: var(--space-3); font: var(--fw-regular) var(--text-sm)/var(--leading-code) var(--font-mono);
    white-space: pre-wrap; color: var(--text-body);
  }}

  /* The sign-in card is the whole page before there is a session, so it gets
     the product mark and sits on the void rather than in the shell. */
  #login {{ max-width: 27rem; margin: 14vh auto; box-shadow: var(--shadow-md), var(--edge-top); }}

  /* --- brand & rail ------------------------------------------------------ */
  .brand {{ display: flex; align-items: center; gap: var(--space-3); }}
  .brand .mark {{
    display: grid; place-items: center; width: 34px; height: 34px; flex: none;
    border-radius: var(--radius-sm); color: var(--ink-950);
    background: linear-gradient(150deg, var(--sentinel-500), var(--signal-500));
  }}
  .brand .mark svg {{ width: 18px; height: 18px; }}
  .wordmark {{ display: flex; flex-direction: column; gap: 1px; min-width: 0; }}
  .wordmark .name {{
    font: var(--fw-semibold) var(--text-base)/1.1 var(--font-display);
    letter-spacing: var(--tracking-tight); color: var(--text-strong);
  }}
  .wordmark .sub {{
    font: var(--fw-regular) var(--text-2xs)/1.2 var(--font-mono);
    color: var(--text-faint);
  }}

  .search {{
    display: flex; align-items: center; gap: var(--space-2);
    padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm);
    background: var(--surface-sunken); border: 1px solid var(--border-subtle);
  }}
  .search svg {{ width: 14px; height: 14px; flex: none; color: var(--text-faint); }}
  .search input {{
    flex: 1; min-width: 0; background: transparent; border: 0; padding: 0;
    color: var(--text-body); font-size: var(--text-sm);
  }}
  .search input:focus {{ outline: none; box-shadow: none; }}
  /* The input cancels the global ring, so the box it sits in shows the focus. */
  .search:focus-within {{ border-color: var(--brand); box-shadow: var(--glow-focus); }}

  nav {{ display: flex; flex-direction: column; gap: var(--space-4); }}
  nav .group {{ display: flex; flex-direction: column; gap: 3px; }}
  aside button.navitem {{
    display: flex; align-items: center; gap: var(--space-2);
  }}
  aside button.navitem svg {{ width: 15px; height: 15px; flex: none; }}

  /* Category icons are quiet: colour in the rail belongs to the accent that
     marks where you are, and to nothing else. Twelve tinted icons were a paint
     chart, and the tints took meaning away from the status colours. */
  aside button.navitem.cat {{ padding-block: var(--space-2); }}
  aside button.navitem.cat svg {{ color: var(--cat, var(--text-muted)); width: 17px; height: 17px; }}
  aside button.navitem.cat.on {{ color: var(--text-strong); background: var(--surface-raised); }}
  aside button.navitem.cat.on::before {{ background: var(--cat, var(--brand)); }}
  aside button.navitem.cat:hover svg {{ filter: brightness(1.25); }}

  /* The pages inside the category, in the content rather than the rail. It sits
     above the heading because it is what the heading is one of.

     This is the only navigation a page carries. A divided view — routing, with
     a pane per protocol — used to print its panes a second time in a strip of
     its own directly underneath, which is two rows of buttons for one decision
     and no way to tell which of them you are standing in. The panes are pages
     of the category like any other, so they are listed here, once, with the
     marks that used to justify the second row: an icon per page and a dot on
     the ones that already carry configuration. */
  .secstrip {{
    display: flex; flex-wrap: wrap; gap: var(--space-1);
    padding: 0 var(--space-6); margin-bottom: var(--space-2);
  }}
  .secstrip:empty {{ display: none; }}
  .secstrip .secitem {{
    display: inline-flex; align-items: center; gap: var(--space-2);
    background: none; border: 0; border-bottom: 2px solid transparent;
    padding: var(--space-2) var(--space-3); cursor: pointer;
    font: var(--fw-medium) var(--text-sm)/1.2 var(--font-sans); color: var(--text-muted);
  }}
  .secstrip .secitem svg {{ width: 14px; height: 14px; flex: none; opacity: .8; }}
  .secstrip .secitem:hover {{ color: var(--text-strong); }}
  .secstrip .secitem.on {{ color: var(--text-strong); border-bottom-color: var(--cat, var(--brand)); }}
  /* Configured is not a status, and a mark that borrowed the colour of "up"
     would tell an operator something the appliance never said. */
  .secstrip .secitem .live {{
    width: 5px; height: 5px; border-radius: 50%;
    background: var(--text-faint); flex: none;
  }}

  /* The dashboard's top row. A tile is a number and what it counts; the colour
     is the same one its category carries in the rail, so the eye can follow a
     tile to the page that explains it. */
  /* The same tracks as .cards above it: two tile bands whose columns do not
     line up read as two unrelated pages sharing a scroll position. */
  /* One structured strip, not a row of cards: the figures share one border and
     are divided by vertical rules, so the page opens with a single quiet
     instrument panel instead of five competing tiles. */
  .stats {{
    display: flex; flex-wrap: wrap; margin-bottom: var(--space-4);
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-lg); overflow: hidden;
  }}
  .stat {{
    display: flex; flex-direction: column; gap: 2px; flex: 1 1 11rem;
    padding: var(--space-3) var(--space-4);
    border-right: 1px solid var(--border-subtle);
  }}
  .stat:last-child {{ border-right: 0; }}
  .stat .slabel {{
    font: var(--fw-medium) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body); color: var(--text-muted);
  }}
  .stat .svalue {{
    font: var(--fw-semibold) var(--text-lg)/1.2 var(--font-mono);
    color: var(--text-strong); font-variant-numeric: tabular-nums;
  }}
  .stat .sfoot {{ font: var(--text-xs)/1.3 var(--font-sans); color: var(--text-faint); }}

  /* Two cards side by side where there is room, stacked where there is not. */
  /* Eine Zeile einer Befehlsausgabe, nicht eine Zahl: linksbündig, monospace
     und ohne Umbruch -- die Karte scrollt, statt die Zeile zu zerlegen. */
  td.line {{
    font: var(--text-xs)/1.5 var(--font-mono); color: var(--text-muted);
    white-space: pre; text-align: left;
  }}
  .dashgrid {{
    display: grid; gap: var(--space-3); margin-bottom: var(--space-4);
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  }}

  .cluster {{
    margin-top: auto; display: flex; flex-direction: column; gap: var(--space-3);
    padding: var(--space-4); background: var(--surface-sunken);
    border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);
  }}
  .cluster .clabel {{
    font: var(--fw-semibold) var(--text-xs)/1.2 var(--font-sans); color: var(--text-muted);
  }}
  .cluster button {{
    display: grid; grid-template-columns: max-content minmax(0, 1fr);
    align-items: center; column-gap: var(--space-2); row-gap: var(--space-1);
    font-size: var(--text-sm); text-align: left;
  }}
  .cluster .role {{
    margin-left: 0; font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono);
    color: var(--text-muted);
  }}
  .cluster .member-name {{ min-width: 0; overflow-wrap: anywhere; }}
  .cluster .member-state {{
    grid-column: 2; margin-left: 0; display: flex; align-items: center;
    flex-wrap: wrap; gap: var(--space-1) var(--space-2); text-align: left;
  }}
  .cluster .crev {{
    font-family: var(--font-mono); font-size: var(--text-2xs); color: var(--text-faint);
  }}
  .dot {{
    width: 8px; height: 8px; flex: none; border-radius: var(--radius-pill);
    background: var(--text-faint);
  }}
  .dot.up {{ background: var(--status-up); box-shadow: 0 0 8px -1px var(--status-up); }}
  .dot.down {{ background: var(--status-down); }}

  /* --- header ------------------------------------------------------------ */
  .crumbs {{ display: flex; align-items: center; min-width: 0; flex: 1 1 220px; }}
  .crumbs .slug {{
    font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-muted);
    letter-spacing: .01em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }}

  /* --- staged changes ---------------------------------------------------- */
  /* The dock's composition (position, wrapping, the room the page leaves for
     it) lives in ui/src/shell.css with the rest of the shell. */
  .stagedtext {{ display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1 1 220px; }}
  .stagedtext .t {{ font: var(--fw-semibold) var(--text-base) var(--font-sans); color: var(--text-strong); }}
  .stagedtext .b {{ font-size: var(--text-sm); color: var(--text-muted); }}

  /* --- object rows (the policy list) ------------------------------------- */
  .toolbar {{
    display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3);
    margin-bottom: var(--space-4);
  }}
  .inline {{ display: flex; align-items: center; gap: var(--space-2); min-width: 0; max-width: 100%; }}
  .inline > span {{ font-size: var(--text-sm); color: var(--text-muted); white-space: nowrap; }}
  .inline select, .inline input {{ width: auto; min-width: 0; max-width: 100%; }}

  /* The one surface that is about to change something, marked by an amber edge.
     It lays out nothing itself — the mask inside it brings its own groups and
     columns, and a grid wrapped in a grid is two layouts fighting over the same
     fields. */
  .addpanel {{
    display: block; border-radius: var(--radius-sm);
    border-color: var(--sentinel-600);
  }}
  .field > span:first-child, .field > label:first-child {{
    font: var(--fw-medium) var(--text-xs)/1.2 var(--font-sans); color: var(--text-muted);
    text-transform: none; letter-spacing: 0;
  }}

  .mono {{
    font-family: var(--font-mono); font-size: var(--text-sm); color: var(--text-body);
    overflow-wrap: anywhere; min-width: 0;
  }}
  /* A remark under the thing it is about. */
  .sub {{ font-size: var(--text-2xs); color: var(--text-muted); }}

  /* The action is a badge because it changes what every other field means. */
  .act {{
    display: inline-flex; align-items: center; flex: none;
    padding: 1px var(--space-2); border-radius: var(--radius-sm);
    font: var(--fw-medium) var(--text-xs)/1.6 var(--font-sans);
    letter-spacing: var(--tracking-body);
    border: 1px solid currentColor; white-space: nowrap;
  }}
  /* Within the denied family the difference is carried by SHAPE, not by hue:
     `drop` is filled, `reject` is a dashed outline. Allow against deny is
     therefore never a hue-matching exercise, and it still reads on a screen
     nobody calibrated, in a screenshot, and in greyscale. Amber is kept for
     caution alone — a rule that answers is not a warning. */
  /* No modifier: what a thing *is*. "Configured" is not a status and may not
     borrow a signal colour — that is how a console ends up green because a
     field is filled in. */
  .act {{ color: var(--text-muted); border-color: var(--border-strong); }}
  .act.warn {{
    color: var(--status-warn); background: color-mix(in srgb, var(--status-warn) 12%, transparent);
    border-color: currentColor;
  }}
  .act.accept {{ color: var(--status-up); background: color-mix(in srgb, var(--status-up) 12%, transparent); border-color: currentColor; }}
  .act.drop {{ color: var(--status-down); background: color-mix(in srgb, var(--status-down) 12%, transparent); }}
  .act.reject {{ color: var(--status-down); background: none; border-style: dashed; }}

  /* --- pending changes --------------------------------------------------- */
  .pill.warn {{ color: var(--amber-300); }}
  .pill.warn::before {{ background: var(--status-warn); }}
  /* The header's staged-changes indicator is the single global answer to "am I
     editing live state?" — the one status on the page that earns a frame. It is
     also the way back to the review, so it behaves like a control. */
  #stagedbadge.warn {{
    padding: 3px var(--space-3); border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-warn) 9%, transparent);
    border: 1px solid color-mix(in srgb, var(--status-warn) 42%, transparent);
    cursor: pointer;
  }}
  #stagedbadge.warn:hover {{
    background: color-mix(in srgb, var(--status-warn) 14%, transparent);
  }}
  .userchip {{
    display: inline-flex; align-items: center; gap: var(--space-2);
    color: var(--text-muted); font-size: var(--text-sm); white-space: nowrap;
  }}
  .userchip .init {{
    display: inline-flex; align-items: center; justify-content: center;
    width: 26px; height: 26px; border-radius: var(--radius-sm);
    border: 1px solid var(--border); background: var(--surface-raised);
    font: var(--fw-semibold) var(--text-2xs)/1 var(--font-sans);
    color: var(--text-body); letter-spacing: .02em;
  }}
  .dot.warn {{ background: var(--status-warn); box-shadow: 0 0 8px -1px var(--status-warn); }}
  .change {{
    display: flex; align-items: center; gap: var(--space-3);
    padding: var(--space-2) 0; border-bottom: 1px solid var(--border-subtle);
  }}
  .change:last-child {{ border-bottom: 0; }}
  .change .what {{ flex: 1 1 auto; min-width: 0; font-size: var(--text-sm); color: var(--text-body); }}
  /* An answer can run to several lines; its dot belongs to the first. */
  #resultout .change {{ align-items: flex-start; }}
  #resultout .change .dot {{ flex: none; margin-top: .5em; }}
  #resultout .what {{ overflow-wrap: anywhere; line-height: 1.5; }}
  #resultout .advice .lbl {{ display: block; color: var(--text-strong); font-weight: var(--fw-medium); }}
  #stagedlist {{ background: none; border: 0; border-left: 0; padding: 0; white-space: normal; }}

  /* --- dashboard tiles ---------------------------------------------------- */
  .kpi {{
    display: flex; flex-direction: column; gap: var(--space-1);
    border: 1px solid var(--border); border-radius: var(--radius-lg);
    background: var(--surface);
    padding: var(--space-4) var(--space-5);
    transition: border-color var(--dur-fast) ease;
  }}
  .kpi:hover {{ border-color: var(--border-strong); }}
  .kpi .klabel {{
    font: var(--fw-semibold) var(--text-xs)/1.2 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted);
  }}
  .kpi .kfoot {{ font-size: var(--text-xs); color: var(--text-faint); }}
  /* State at conversation volume. The dot and the word carry the code —
     red still means down — but a display-size "inactive" made an expected
     state the loudest thing on the page, and a page that shouts its normal
     state has nothing left for an abnormal one. */
  .kpi .metric {{
    font-size: var(--text-lg); font-weight: var(--fw-medium);
    letter-spacing: var(--tracking-tight);
  }}

  /* --- section headings inside a view ------------------------------------- */
  /* A heading and the control beside it belong on one line, centred — on a
     baseline the button hangs below the text it belongs to. */
  .section {{
    display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap;
    margin: var(--space-6) 0 var(--space-3);
    padding-bottom: var(--space-2);
    border-bottom: 1px solid var(--border-subtle);
  }}
  .section:first-child {{ margin-top: 0; }}
  .section h3 {{ font-size: var(--text-lg); }}
  .section p {{ color: var(--text-muted); font-size: var(--text-sm); }}
  .lede {{
    color: var(--text-muted); font-size: var(--text-sm);
    max-width: 66ch; margin: 0 0 var(--space-5);
  }}

  /* ======================================================================
     The gutter.

     Every label on a page — a group heading, the command a pane is showing the
     output of — leaves the flow of the thing it names and stands in a margin
     column of one fixed width. The page then has exactly one left edge for
     labels and one for content: a ruler laid against either side touches every
     item on it. The body keeps an uninterrupted measure instead of being
     broken every few centimetres by a heading row, which is what made a long
     section read as a stack of unrelated boxes.

     The sections themselves are separated by a hairline and space rather than
     by a border around each one. A box inside a box is two frames around
     content that needed none.
     ====================================================================== */
  .spread {{
    display: grid;
    grid-template-columns: var(--gutter) minmax(0, 1fr);
    column-gap: var(--gutter-gap);
    align-content: start;
    background: none; border: 0; box-shadow: none;
    border-top: 1px solid var(--border-subtle);
    /* A band earns its height from its fields, not from its chrome: 2rem of
       lead over a group holding one control was more heading than mask. */
    padding: var(--space-5) 0 var(--space-4);
    margin: 0;
  }}
  .spread.first {{ border-top: 0; padding-top: var(--space-2); }}
  .spread > * {{ grid-column: 2; min-width: 0; }}
  .spread > .margin {{ grid-column: 1; }}
  .margin {{ min-width: 0; padding-top: 2px; }}
  .margin > h3 {{
    display: block; margin: 0;
    font: var(--fw-semibold) var(--text-xs)/1.35 var(--font-sans);
    letter-spacing: var(--tracking-body);
    color: var(--text-muted);
    padding-bottom: var(--space-2);
    border-bottom: 1px solid var(--border);
  }}
  .margin > .cmd {{
    display: block; margin: var(--space-3) 0 0;
    font: var(--fw-regular) var(--text-2xs)/1.6 var(--font-mono);
    color: var(--text-muted); overflow-wrap: break-word;
  }}
  .sectionbar {{
    display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap;
    min-height: 2rem;
  }}
  .sectionbar button, .sectionbar select {{ width: auto; }}
  /* What belongs under a heading that stands in the margin keeps the content
     edge, so the page reads as two columns even where the markup is a stack. */
  .inset {{ margin-left: calc(var(--gutter) + var(--gutter-gap)); }}
  /* …and where there is no margin column to keep the edge of — inside a modal,
     which has its own edges and no room for a 208px one — the headings go back
     above what they name and nothing is indented. `inset` would have done half
     of this and pushed the whole mask sideways doing it. */
  .flush .spread {{ grid-template-columns: minmax(0, 1fr); }}
  .flush .spread > * {{ grid-column: 1; }}
  .flush .spread > .margin {{ margin-bottom: var(--space-3); }}
  /* A rail, a gutter and a table of six columns do not fit on a laptop held
     sideways. Below the width where the margin column would start eating the
     content, the label simply goes back above what it names. */
  @media (max-width: 1180px) {{
    .spread {{ grid-template-columns: minmax(0, 1fr); }}
    .spread > *, .spread > .margin {{ grid-column: 1; }}
    .spread > .margin {{ margin-bottom: var(--space-3); }}
    .inset {{ margin-left: 0; }}
  }}

  /* --- object lists, set as a board --------------------------------------
     A list of named objects is a timetable: real column heads, one row per
     object, values in a face whose figures line up. The card list this
     replaces degraded as it grew — twelve cards are twelve little forms to be
     read across, and nothing above them says what the values mean. A board
     gets better with length rather than worse. */
  /* overflow-y hidden as well: `auto` on one axis drags a vertical stub
     along on some platforms, and a table never needs to scroll inside its
     own card vertically — the page does that. */
  .tblwrap {{ overflow-x: auto; overflow-y: hidden; }}
  table.otbl {{ table-layout: auto; min-width: 100%; }}
  /* Not sticky here: the app bar is already pinned, and a second pinned strip
     sliding underneath it is a column head an operator cannot read. */
  table.otbl th {{ position: static; background: none; }}
  table.otbl td {{ vertical-align: middle; }}
  table.otbl td.mark {{
    box-shadow: inset 3px 0 0 var(--border-strong);
    padding-left: var(--space-4); width: 1%; white-space: nowrap;
  }}
  table.otbl tr.accept > td.mark {{ box-shadow: inset 3px 0 0 var(--status-up); }}
  table.otbl tr.warn > td.mark {{ box-shadow: inset 3px 0 0 var(--status-warn); }}
  table.otbl tr.drop > td.mark {{ box-shadow: inset 3px 0 0 var(--status-down); }}
  /* A rejection is a denial too, so it is red — but its bar is broken the way
     its chip is dashed, so the two denials are told apart without reading the
     hue at all. */
  table.otbl tr.reject > td.mark {{
    box-shadow: none;
    background-image: repeating-linear-gradient(180deg, var(--status-down) 0 4px, transparent 4px 9px);
    background-size: 3px 100%; background-repeat: no-repeat; background-position: left top;
  }}
  table.otbl td.end {{ text-align: right; white-space: nowrap; width: 1%; }}
  table.otbl td.end .btn {{ margin-left: var(--space-2); }}
  /* Row actions are furniture, not content. Forty rules meant eighty framed
     buttons — a wall of chrome beside three columns of information. At rest
     they are words; the frame appears under the pointer, where it means
     something. Focus keeps its ring, so the keyboard loses nothing. */
  table.otbl td.end .btn {{
    background: transparent; border-color: transparent; color: var(--text-muted);
  }}
  table.otbl td.end .btn:hover {{
    background: var(--surface-hover); border-color: var(--border);
    color: var(--text-strong);
  }}
  table.otbl td.end .btn:focus-visible {{ border-color: var(--brand); }}
  /* Administratively off: still listed, visibly not in force. */
  table.otbl tr.off > td {{ opacity: .55; }}
  table.otbl .val {{
    font-family: var(--font-mono); color: var(--text-strong);
    font-variant-numeric: tabular-nums; overflow-wrap: anywhere;
  }}
  table.otbl .val.dim {{ color: var(--text-muted); }}
  /* A log's values are a clock and an address, and both are read as one word.
     Breaking them where they happen to run out of room turns 12:00:04 into two
     lines that say nothing — so here they stay whole and the wrapper scrolls,
     which is what it is for. */
  #loglist table.otbl .val, #loglist table.otbl .sub {{
    overflow-wrap: normal; white-space: nowrap;
  }}
  table.otbl .sub {{
    display: block; margin-top: 2px;
    font: var(--fw-regular) var(--text-2xs)/1.4 var(--font-mono); color: var(--text-faint);
  }}
  table.otbl td.ord {{
    font-family: var(--font-mono); color: var(--text-faint);
    font-variant-numeric: tabular-nums; width: 1%;
  }}
  /* The row that opens under an object being edited: the same field grid the
     add panel uses, in place — an operator should not have to learn two shapes
     for one job. */
  table.otbl tr.editrow > td {{
    padding: var(--space-4) var(--space-4) var(--space-5);
    background: var(--surface-sunken);
  }}
  table.otbl tr.editrow .addpanel {{ border: 0; background: none; padding: 0; margin: 0; }}
  .empty {{ color: var(--text-muted); font-size: var(--text-sm); padding: var(--space-4) 0; }}

  /* Fields are as wide as the data they hold. A port is five characters, and a
     box eighteen wide beside it says the console does not know what a port is;
     an address list needs the run. Uniform columns are how a mask stops being
     readable as a set of related facts. */
  .field.w-s input, .field.w-s select {{ max-width: 124px; }}
  .field.w-m input, .field.w-m select {{ max-width: 208px; }}
  .field.w-l {{ grid-column: span 2; }}
  /* A switch is as wide as a switch. It sits in the column it was given and
     stops there, rather than stretching a two-state control across a track
     sized for an address. */
  .field.w-auto > .switch {{ align-self: start; }}

  /* --- the settings mask -------------------------------------------------
     A mask is a stack of groups; a group is a spread. The container it is put
     in lays out nothing, so the two never fight over the same fields. */
  .maskhost {{ display: block; }}
  .mask {{ display: block; }}
  /* A mask that starts with a heading has an empty leading row. */
  .mask > .grid:empty {{ display: none; }}
  .mask > .spread:first-child {{ border-top: 0; padding-top: 0; }}
  .mask > .spread:last-child {{ padding-bottom: 0; }}
  /* The controls that act on a mask, on a line of their own under it: sitting
     in the next field's cell, a button reads as another field. */
  .maskfoot {{
    display: flex; align-items: center; gap: var(--space-3); flex-wrap: wrap;
    margin-top: var(--space-5); padding-top: var(--space-4);
    border-top: 1px solid var(--border-subtle);
  }}
  .maskhost:has(.mask > .spread) > .maskfoot,
  .maskhost:has(.mask > .spread) > .formerr {{
    margin-left: calc(var(--gutter) + var(--gutter-gap));
  }}
  /* …but only where the mask opened the gutter itself. A mask inside a panel
     that is already indented has no margin column, so its foot has nothing to
     line up with. */
  .inset .maskfoot, .spread .maskfoot, .flush .maskfoot,
  .inset .formerr, .spread .formerr, .flush .formerr {{ margin-left: 0; }}
  @media (max-width: 1180px) {{
    .maskhost:has(.mask > .spread) > .maskfoot,
    .maskhost:has(.mask > .spread) > .formerr {{ margin-left: 0; }}
  }}
  /* A box that holds a mask is not a box: the mask's own groups carry the
     structure, and a frame around them is a frame around nothing. */
  .card.plain {{
    background: none; border: 0; box-shadow: none;
    padding: 0; margin: 0 0 var(--space-4);
  }}
  /* One gutter to a page. Where a spread ends up inside another one — a mask
     with groups inside a section that already has a margin — the inner label
     goes back above what it names rather than opening a second margin at
     416px. */
  .spread .spread, .inset .spread {{ grid-template-columns: minmax(0, 1fr); }}
  .spread .spread > *, .inset .spread > * {{ grid-column: 1; }}
  .spread .spread > .margin, .inset .spread > .margin {{ margin-bottom: var(--space-3); }}

  /* Reduced motion means fewer and gentler, not none. What is dropped is
     movement — the switch knob, the dialog's scale — while the fades
     that tell an operator a surface arrived are kept, and kept short. Turning
     every transition off wholesale takes away the explanation along with the
     motion. */
  @media (prefers-reduced-motion: reduce) {{
    /* The knob still changes side — that is the state, not decoration — but it
       stops sliding there. The colour still moves, because that is what says
       the switch took the press. */
    .knob::after {{ transition: background var(--dur-fast) ease; }}
    dialog {{
      transform: none;
      transition: opacity var(--dur-fast) ease,
                  overlay var(--dur-fast) allow-discrete,
                  display var(--dur-fast) allow-discrete;
    }}
    dialog[open] {{ transform: none; }}
    @starting-style {{ dialog[open] {{ transform: none; }} }}
  }}
{management_css}
</style>
</head>
<body>

<section id="login" class="card">
  <div class="brand" style="margin-bottom:var(--space-5)">
    <span class="mark"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
    <span class="wordmark">
      <span class="name">Velstra Sentinel</span>
      <span class="sub">Appliance console</span>
    </span>
  </div>
  <!-- Signing in as somebody. The console used to ask only for the machine
       token, so in practice one secret was passed around and the accounts and
       permission groups on the box were configuration nobody could use. -->
  <form id="loginform">
    <div class="grid2" style="margin-bottom:var(--space-4)">
      <label class="field">
        <span>Username</span>
        <input id="username" autocomplete="username" placeholder="admin">
      </label>
      <label class="field">
        <span>Password</span>
        <input id="password" type="password" autocomplete="current-password">
      </label>
      <!-- Always offered, and sent with the password in the one request. The
           appliance used to ask for it only after the password had been
           accepted, which told anybody guessing that the password was right;
           an account without a second factor simply leaves it empty. -->
      <label class="field" id="codefield">
        <span>One-time code (if enabled)</span>
        <input id="code" inputmode="numeric" autocomplete="one-time-code"
               maxlength="6" placeholder="000000">
      </label>
    </div>
    <button class="btn primary" type="submit" style="width:100%">Sign in</button>
  </form>

  <div id="tokenway" class="hidden" style="margin-top:var(--space-4)">
    <p style="margin:0 0 var(--space-3);color:var(--text-muted);font-size:var(--text-sm)">
      The management token — the same bearer token the API takes, and the way in
      before any account exists. Kept for this tab only and never written to disk.
    </p>
    <form class="row" id="tokenform">
      <input id="token" type="password" placeholder="management token" autocomplete="off"
             style="flex:1 1 14rem">
      <button class="btn" type="submit">Use token</button>
    </form>
  </div>
  <p id="loginerr" class="err" style="margin-top:var(--space-3)"></p>
  <button class="btn" id="tokentoggle"
          style="margin-top:var(--space-3);width:100%">Sign in with a token instead</button>
</section>

<div class="app hidden" id="app">
  <div id="banner" class="err hidden" style="grid-column:1/-1;padding:var(--space-3) var(--space-5);border-bottom:1px solid var(--border)"></div>
  <aside>
    <div class="brand">
      <span class="mark"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
      <span class="wordmark">
        <span class="name">Velstra Sentinel</span>
        <span class="sub" id="navhost">appliance console</span>
      </span>
      <button id="navtoggle" class="btn mobile-nav-toggle" aria-expanded="false" aria-controls="navcontents" type="button">Menu</button>
    </div>

    <div id="navcontents">
    <label class="search" for="navsearch">
      <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
      <input id="navsearch" placeholder="Find a page or setting" aria-label="Find a page or setting" autocomplete="off">
      <button id="navclear" type="button" class="nav-clear hidden" aria-label="Clear navigation search">×</button>
    </label>
    <button id="palettehint" class="palhint" type="button"
            aria-keyshortcuts="Meta+K Control+K">
      <span>Jump to a page</span><kbd>⌘K</kbd>
    </button>

    <nav id="nav"></nav>
    <div id="matches"></div>

    <div class="cluster">
      <span class="clabel">Cluster</span>
      <div id="clusterlist"></div>
      <p id="cluster-sync-note" class="hint hidden" role="status"></p>
      <span class="crev" id="clusterrev">rev —</span>
    </div>

    <button class="btn" id="signout" style="width:100%">Sign out</button>
    </div>
  </aside>

  <main>
    <header class="bar">
      <!-- The bar says where you are and what is waiting to be applied; the
           page header below says what the page is. Two titles, one on top of
           the other, was the same word twice. -->
      <div class="crumbs">
        <span class="slug" id="crumb">appliance</span>
      </div>
      <span class="spacer"></span>
      <span class="pill" id="stagedbadge">no staged changes</span>
      <button class="iconbtn" id="refresh" title="Reload this page" aria-label="Reload this page">
        <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/></svg>
      </button>
      <button class="iconbtn" id="theme" title="Appearance" aria-label="Appearance"></button>
      <!-- Who is driving. The identity sits where every console in the family
           puts it — top right — so the answer to "am I the right account for
           this?" never needs a trip to the sidebar. -->
      <span class="userchip" id="userchip">
        <span class="init" id="whoinit">MT</span>
        <span class="uname" id="whoname">management token</span>
      </span>
      <span class="pill warn hidden" id="permpill">read-only</span>
    </header>

    <!-- The change dock. Staging is the console's central promise — nothing
         reaches the appliance until Apply — so the batch travels with the
         operator at the foot of the window instead of pushing every page down
         from the top. One row at rest: how much is waiting, what was staged
         last, and the only Apply there is. Review opens the batch itself, each
         change with the exact commands it will send. -->
    <section class="staged hidden" id="stagedcard" aria-label="Staged changes">
      <div class="stagedhead">
        <span class="dot warn" aria-hidden="true"></span>
        <span class="stagedtext">
          <span class="t" id="stagedtitle">Staged changes</span>
          <span class="b" id="stagedlatest" role="status" aria-live="polite">Nothing reaches the appliance until you apply.</span>
        </span>
        <span class="row stagedactions">
          <button class="btn" id="stagedreview" type="button" aria-expanded="false" aria-controls="stagedlist">Review</button>
          <button class="btn" id="discard" type="button">Discard</button>
          <button class="btn" id="validate" type="button">Validate</button>
          <button class="btn primary" id="applystaged" type="button">Apply and save</button>
        </span>
      </div>
      <div class="script hidden" id="stagedlist"></div>
    </section>

    <div id="react-confirmation"></div>
    <div class="secstrip" id="sectionstrip"></div>
    <div class="page" id="pagehead"></div>
    <nav class="pageindex hidden" id="pageindex" aria-label="On this page"></nav>
    <p class="note hidden" id="write-boundary" role="status"></p>

    <div id="view-dashboard">
      <!-- Saved rules this version refuses, which the boot ran the way 1.0.0
           enforced them (GET /api/v1/status boot_warnings). Outside the
           collapsible details: the CLI says it in `show system` and the
           `configure` banner, and the console's landing page says it too. -->
      <div class="err hidden" id="bootwarn" role="alert"></div>
      <!-- What the box is, in numbers, before any chart. An operator opening a
           router console wants to know the size of the thing they are looking
           at -- how many links, how many routes, how many rules -- and a page
           that opens with a time series answers a question they have not asked
           yet. -->
      <!-- First steps, read off the configuration: what a new appliance still
           needs before it is a firewall somebody can hand over. It answers
           "what do I do first?" on the page an operator lands on, and it goes
           away by itself once the answers are in the configuration. -->
      <details class="setup hidden" id="setupcard">
        <summary>
          <span class="st" id="setuptitle">Finish setting up</span>
          <span class="sb" id="setupsummary"></span>
        </summary>
        <ol id="setuplist"></ol>
      </details>
      <div id="react-dashboard"></div>
      <details class="dashboard-details"><summary>System details and diagnostics<span>Addresses, routes, logs and counters</span></summary>
      <div class="stats" id="stats"></div>
      <div class="cards" id="services"></div>
      <div class="dashgrid">
        <div class="card">
          <h3>Interfaces</h3>
          <div class="tblwrap"><table id="dashlinks"></table></div>
        </div>
        <div class="card">
          <h3>System</h3>
          <table id="dashsystem"></table>
        </div>
      </div>
      <div class="cards" id="graphs"></div>
      <div class="dashgrid">
        <div class="card">
          <h3>Routes</h3>
          <div class="tblwrap"><table id="dashroutes"></table></div>
        </div>
        <div class="card">
          <h3>Rules carrying traffic</h3>
          <div class="tblwrap"><table id="dashrules"></table></div>
        </div>
      </div>
      <div class="card">
        <h3>Recent log</h3>
        <div class="tblwrap"><pre class="out" id="dashlog"></pre></div>
      </div>
      <div class="card">
        <h3>Counters</h3>
        <label class="check">
          <input type="checkbox" id="allcounters">
          <span>Show counters that are still zero</span>
        </label>
        <div class="tblwrap"><table id="counters"></table></div>
      </div>
      </details>
    </div>

    <div id="view-flows" class="hidden"><div id="react-flows"></div></div>
    <div id="view-rules" class="hidden">
      <div class="toolbar">
        <label class="inline">
          <span>When no rule matches</span>
          <select id="defaultpolicy" title="The global default action for traffic no rule and no zone posture decides">
            <option value="">(unchanged)</option>
            <option value="drop">drop</option>
            <option value="reject">reject</option>
            <option value="accept">accept</option>
          </select>
        </label>
        <span class="spacer"></span>
        <button class="btn" id="togglerule" disabled data-config-loading aria-busy="true" title="Loading configuration…">New rule</button>
      </div>

      <!-- Built by `renderAddPanel` from the same field table as the editor. -->
      <div class="card addpanel hidden" id="addrulepanel"></div>

      <div id="rulelist"></div>
      <div class="card">
        <h3>What the rules have matched</h3>
        <pre class="out" id="rulesshow">…</pre>
      </div>
    </div>

    <div id="view-zones" class="hidden">
      <div class="card">
        <h3>Global posture</h3>
        <p class="lede" style="margin:0 0 var(--space-3)">What every zone inherits.</p>
      <details class="ledemore"><summary>Details</summary><p>A zone leaving a field unset takes the value from here — the same thing as leaving it out of the config.</p></details>
        <div class="addpanel" id="globalform"></div>
      </div>

      <div class="card">
        <h3>Connection timeouts</h3>
        <p class="lede" style="margin:0 0 var(--space-3)">
          Idle time before a connection expires, in seconds (1–604800).
          Clear a value to restore its default.
        </p>
        <div class="addpanel" id="conntrackform"></div>
      </div>

      <div class="section">
        <h3>Zones</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglezone" disabled data-config-loading aria-busy="true" title="Loading configuration…">New zone</button>
      </div>
      <div class="card addpanel hidden" id="addzonepanel"></div>
      <div id="zonelist"></div>
    </div>

    <div id="view-nat" class="hidden">
      <div class="section">
        <h3>Source NAT</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglesnat" disabled data-config-loading aria-busy="true" title="Loading configuration…">New source rule</button>
      </div>
      <div class="card addpanel hidden" id="addsnatpanel"></div>
      <div id="snatlist"></div>

      <div class="section">
        <h3>Destination NAT</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleddnat" disabled data-config-loading aria-busy="true" title="Loading configuration…">New port forward</button>
      </div>
      <div class="card addpanel hidden" id="adddnatpanel"></div>
      <div id="dnatlist"></div>

      <div class="card">
        <h3>NAT64</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">Translate IPv6 clients to IPv4 using this prefix.</p>
      <details class="ledemore"><summary>Details</summary><p>Clients also need DNS64 to resolve IPv4-only names into the translation prefix.</p></details>
        <div class="grid" id="nat64form"></div>
      </div>

      <div class="section">
        <h3>Prefix translation</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglenpt" disabled data-config-loading aria-busy="true" title="Loading configuration…">New translation</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">
        Translate IPv6 prefixes at the border while preserving host addresses.
        NPTv6 is stateless; it does not track connections.
      </p>
      <div class="card addpanel hidden" id="addnptpanel"></div>
      <div id="nptlist"></div>

      <div class="card">
        <h3>Live NAT state</h3><pre class="out" id="natshow">…</pre>
      </div>
    </div>


    <div id="view-ipsec" class="hidden">
      <div class="section">
        <h3>Site-to-site tunnels</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleipsec" disabled data-config-loading aria-busy="true">New tunnel</button>
      </div>
      <div class="card addpanel hidden" id="addipsecpanel"></div>
      <div id="ipseclist"></div>
      <div class="card">
        <h3>Security associations</h3><pre class="out" id="ipsecshow">…</pre>
      </div>
    </div>

    <div id="view-wireguard" class="hidden">
      <div class="section">
        <h3>Interfaces</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglewg" disabled data-config-loading aria-busy="true" title="Loading configuration…">New interface</button>
      </div>
      <div class="card addpanel hidden" id="addwgpanel"></div>
      <div id="wglist"></div>
      <p class="lede" style="margin:var(--space-3) 0 var(--space-6)">
        A private key is generated on the appliance — set it to
        <code>generate</code> rather than pasting a key into a browser.
      </p>

      <div class="section">
        <h3>Peers</h3>
        <span class="spacer"></span>
        <label class="inline"><span>on</span><select id="wgtunnel"></select></label>
        <button class="btn" id="togglewgpeer" disabled data-config-loading aria-busy="true" title="Loading configuration…">New peer</button>
      </div>
      <div class="card addpanel hidden" id="addwgpeerpanel"></div>
      <div id="wgpeerlist"></div>
      <div class="card">
        <h3>Live tunnels</h3><pre class="out" id="wgshow">…</pre>
      </div>
    </div>

    <div id="view-history" class="hidden">
      <div class="toolbar">
        <label class="inline"><span>Resolution</span>
          <select id="historyres">
            <option value="minute">Last day, by minute</option>
            <option value="quarter">Last month, by quarter hour</option>
            <option value="day">Two years, by day</option>
          </select>
        </label>
      </div>
      <div id="historycharts"></div>
    </div>

    <div id="view-dhcp" class="hidden">
      <div class="section">
        <h3>Servers</h3>
        <span class="spacer"></span>
        <label class="inline"><span>on</span><select id="dhcpiface"></select></label>
        <button class="btn" id="enabledhcp">Enable</button>
      </div>
      <div id="dhcplist"></div>
      <p class="lede" style="margin:var(--space-3) 0 var(--space-6)">
        A server leases from its interface's own static subnet, so the interface
        needs a static address first.
      </p>

      <div class="section">
        <h3>Reservations</h3>
        <span class="spacer"></span>
        <label class="inline"><span>on</span><select id="mapiface"></select></label>
        <button class="btn" id="togglemap" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">The same address every time, for a machine that has to be findable.</p>
      <details class="ledemore"><summary>Details</summary><p>The address must be in the server's subnet but outside its pool, or the server will hand it to somebody else as well.</p></details>
      <div class="card addpanel hidden" id="addmappanel"></div>
      <div id="maplist"></div>

      <div class="section">
        <h3>Router advertisements</h3>
        <span class="spacer"></span>
        <label class="inline"><span>on</span><select id="raiface"></select></label>
        <button class="btn" id="enablera">Enable</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">How IPv6 hosts learn there is a router and what prefix to use.</p>
      <details class="ledemore"><summary>Details</summary><p>Managed sends them to DHCPv6 for an address as well; other-config sends them there for everything but the address.</p></details>
      <div id="ralist"></div>

      <div class="card"><h3>Leases</h3><pre class="out" id="dhcpshow">…</pre></div>
    </div>

    <div id="view-interfaces" class="hidden">
      <div class="section">
        <h3>Interfaces</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleiface" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addifacepanel"></div>
      <div id="ifacelist"></div>
      <div class="card">
        <h3>Live state</h3><pre class="out" id="ifaceshow">…</pre>
      </div>
    </div>


    <div id="view-groups" class="hidden">
      <div class="toolbar">
        <label class="inline"><span>Kind</span>
          <select id="groupkind">
            <option value="address-group">address</option>
            <option value="port-group">port</option>
            <option value="domain-group">domain</option>
            <option value="interface-group">links</option>
            <option value="mac-group">hardware addresses</option>
            <option value="feed-group">published list</option>
            <option value="user-group">VPN users</option>
          </select>
        </label>
        <span class="spacer"></span>
        <button class="btn" id="togglegroup" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addgrouppanel"></div>
      <div id="grouplist"></div>
      <p class="lede" style="margin:var(--space-3) 0 0">
        A group is referenced by a rule's source, destination or port field, so
        one edit here moves every rule that names it.
      </p>
    </div>

    <div id="view-lb" class="hidden">
      <div class="section">
        <h3>Load-balanced services</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglelb" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addlbpanel"></div>
      <div id="lblist"></div>
      <div class="card">
        <h3>Live state</h3><pre class="out" id="lbshow">…</pre>
      </div>
    </div>

    <div id="view-pki" class="hidden">
      <div class="section">
        <h3>Certificate authorities</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleca" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addcapanel"></div>
      <div id="calist"></div>
      <div class="card">
        <h3>Automatic issuance</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">A certificate with <code>ca = "acme"</code> is obtained from this directory instead of signed here.</p>
      <details class="ledemore"><summary>Details</summary><p>The appliance has to be reachable for the challenge it agrees to answer.</p></details>
        <div class="grid" id="acmeform"></div>
      </div>
    </div>

    <div id="view-certs" class="hidden">
      <div class="section">
        <h3>Certificates</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglecert" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addcertpanel"></div>
      <div id="certlist"></div>
      <div class="card">
        <h3>On disk</h3><pre class="out" id="pkishow">…</pre>
      </div>
    </div>

    <div id="view-users" class="hidden">
      <div class="section">
        <h3>Administrators</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleuser" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="adduserpanel"></div>
      <div id="userlist"></div>
      <p class="lede" style="margin:var(--space-3) 0 var(--space-6)">
        Assign a permission group for console/API access. Shell access is a
        separate grant; an account without a group has no management access.
      </p>

      <div class="section">
        <h3>Permission groups</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleadmingroup" disabled data-config-loading aria-busy="true" title="Loading configuration…">New group</button>
      </div>
      <div class="card addpanel hidden" id="addadmingrouppanel"></div>
      <div id="admingrouplist"></div>

      <div class="card">
        <h3>Where a password is checked</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">Use an authentication server for central accounts.</p>
      <details class="ledemore"><summary>Details</summary><p>Local passwords are tried first, retaining access when the directory is unreachable.</p></details>
        <div class="grid" id="aaa-form"></div>
      </div>
      <div class="section">
        <h3>Authentication servers</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleradius" disabled data-config-loading aria-busy="true" title="Loading configuration…">New RADIUS server</button>
      </div>
      <div class="card addpanel hidden" id="addradiuspanel"></div>
      <div id="radiuslist"></div>

      <div class="section">
        <h3>Directories (LDAP)</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleldap" disabled data-config-loading aria-busy="true" title="Loading configuration…">New directory</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">Authenticate with a direct user bind.</p>
      <details class="ledemore"><summary>Details</summary><p>Set the account base and username attribute; no directory-search service account is required.</p></details>
      <div class="card addpanel hidden" id="addldappanel"></div>
      <div id="ldaplist"></div>

      <div class="section">
        <h3>TACACS+ servers</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggletacacs" disabled data-config-loading aria-busy="true" title="Loading configuration…">New TACACS+ server</button>
      </div>
      <div class="card addpanel hidden" id="addtacacspanel"></div>
      <div id="tacacslist"></div>

      <div class="card">
        <h3>Accounts as the appliance sees them</h3>
        <pre class="out" id="usersshow">…</pre>
      </div>
      <p class="lede" style="margin:var(--space-3) 0 0">Read-only inspects permitted data.</p>
      <details class="ledemore"><summary>Details</summary><p>Read-write can stage and apply configuration through the same validated workflow as the CLI.</p></details>
    </div>

    <div id="view-synproxy" class="hidden">
      <div class="section">
        <h3>SYN-protected ports</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglesyn" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addsynpanel"></div>
      <div id="synlist"></div>
      <p class="lede" style="margin:var(--space-3) 0 0">
        Challenge clients before opening TCP connections. Protected connections
        lose window scaling, SACK and timestamps; use only where flood protection
        outweighs those limitations.
      </p>
    </div>

    <div id="view-ids" class="hidden">
      <div class="section">
        <h3>Run-time blocks</h3>
        <span class="spacer"></span>
        <button class="btn" id="liftall">Lift every block</button>
      </div>
      <p class="lede" style="margin:0 0 var(--space-4)">
        Detector blocks take effect immediately and are not saved configuration.
        Lifting a block is an immediate operation, not a staged change.
      </p>
      <div id="blocklist"></div>
      <div class="card">
        <h3>What is watched, and what a hit costs</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Add a ruleset or rule to enable detection. Before blocking on alerts,
          add management networks to <em>never block</em> to avoid locking yourself out.
        </p>
        <div class="grid" id="svc-ids"></div>
      </div>
      <div class="card"><h3>Detector</h3><pre class="out" id="idsshow">…</pre></div>
      <div class="card"><h3>Recent alerts</h3><pre class="out" id="alertshow">…</pre></div>
    </div>

    <div id="view-evpn" class="hidden">
      <div class="card">
        <h3>This box</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Set this appliance's tunnel source and advertised next hop. Choose
          VXLAN or Geneve to match the other tunnel endpoints.
        </p>
        <div class="grid" id="evpnform"></div>
      </div>
      <div class="section">
        <h3>Segments</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleevi" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <p class="lede">A layer-2 segment and the local ports on it.</p>
      <details class="ledemore"><summary>Details</summary><p>The VNI is the segment's id on the wire and the data plane's id for it, so two segments cannot share one.</p></details>
      <div class="card addpanel hidden" id="addevipanel"></div>
      <div id="evilist"></div>
      <div class="section">
        <h3>Tenants</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleipvrf" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <p class="lede">
        Routing <em>between</em> segments, for a tenant with more than one
        subnet. Each names a VRF that has to exist under routing.
      </p>
      <div class="card addpanel hidden" id="addipvrfpanel"></div>
      <div id="ipvrflist"></div>
      <div class="card">
        <h3>Fabric controller</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Register this box with a Velstra fabric controller as a fabric host,
          so its hosts can reach what EVPN learns behind it.
        </p>
        <details class="ledemore"><summary>Details</summary><p>The address, link and encapsulation registered are the ones above. The client certificate's name must equal the host id. Registration only: the controller never configures this box, and removing the section does not remove the host from the controller.</p></details>
        <div class="grid" id="evpn-fabric"></div>
        <pre class="out" id="fabricshow">…</pre>
      </div>
    </div>

    <div id="view-ha" class="hidden">
      <div class="card">
        <h3>Active/passive pair</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Choose witness-backed or two-node election. Keep the control link
          separate from guarded data links.
        </p>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Without a witness, losing every heartbeat path can activate both members
          (split-brain). VLANs on one NIC are not independent paths.
        </p>
        <details class="pairing-help"><summary>Pairing and fail-safe behaviour</summary>
          <p>Run <code>sentinel ha pair --mode two-node</code> to enroll both members,
            or prepare an independent witness and use witness mode.
            Changing this form only stages settings; it does not pair devices or certify failover.</p>
          <p>Disabling a prepared pair closes its guarded data links; it does not restore standalone mode.</p>
        </details>
        <div class="grid" id="haform"></div>
      </div>
      <div class="card">
        <h3>Independent witness</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">Configure this only on the independent witness appliance.</p>
      <details class="ledemore"><summary>Details</summary><p>Its enrollment credential must match the pair's configuration sync secret.</p></details>
        <div class="grid" id="hawitnessform"></div>
      </div>
      <div class="section">
        <h3>Virtual router groups</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglevrrp" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <p class="lede">A tracked interface makes failover follow a lost link.</p>
      <details class="ledemore"><summary>Details</summary><p>When a tracked interface goes
        down this box lowers its own priority by the decrement, and the peer — which did not
        lose that link — takes the address.</p></details>
      <div class="card addpanel hidden" id="addvrrppanel"></div>
      <div id="vrrplist"></div>

      <div class="section"><h3>What the other box knows</h3></div>
      <div class="card">
        <h3>Configuration sync</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Replicate approved commits to peers using the same credential.
          Enter peers as <code>host</code> or <code>host:port</code>.
        </p>
        <div class="grid" id="configsyncform"></div>
      </div>
      <div class="card">
        <h3>Connection sync</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Continuously replicate connection state so the standby can resume existing sessions.
        </p>
        <div class="grid" id="conntracksyncform"></div>
      </div>

      <div class="card"><h3>Live state</h3><pre class="out" id="vrrpshow">…</pre></div>
    </div>





    <div id="view-qos" class="hidden">
      <label class="field" style="max-width:20rem">
        <span>Interface</span><select id="qosiface"></select>
      </label>
      <div class="card"><h3>Discipline</h3><div class="grid" id="qosform"></div></div>
      <div class="card"><h3>Live queues</h3><pre class="out" id="qosshow">…</pre></div>
    </div>

    <div id="view-wan" class="hidden">
      <div class="card">
        <h3>Mode</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">Failover uses the highest-priority uplink that is up; load-balance spreads new connections across them by weight.</p>
      <details class="ledemore"><summary>Details</summary><p>An uplink with no health check is assumed up, which is what makes a check worth configuring.</p></details>
        <div class="grid" id="wan-mode"></div>
      </div>
      <div class="section">
        <h3>Uplinks</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglewan" disabled data-config-loading aria-busy="true" title="Loading configuration…">New uplink</button>
      </div>
      <div class="card addpanel hidden" id="addwanpanel"></div>
      <div id="wanlist"></div>

      <div class="section">
        <h3>Steering</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglewanpolicy" disabled data-config-loading aria-busy="true" title="Loading configuration…">New policy</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">Assign traffic to preferred uplinks and define when it should move to a fallback.</p>
      <details class="ledemore"><summary>Details</summary><p>Uplink health targets and limits govern availability.</p></details>
      <div class="card addpanel hidden" id="addwanpolicypanel"></div>
      <div id="wanpolicylist"></div>

      <div class="card"><h3>Live state</h3><pre class="out" id="wanshow">…</pre></div>
    </div>

    <div id="view-openconnect" class="hidden">
      <div class="card"><h3>Server</h3><div class="grid" id="oc-server"></div></div>
      <div class="section">
        <h3>Accounts</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleocuser" disabled data-config-loading aria-busy="true" title="Loading configuration…">New account</button>
      </div>
      <div class="card addpanel hidden" id="addocuserpanel"></div>
      <div id="oculist"></div>
      <div class="card">
        <h3>Live state</h3><pre class="out" id="ocshow">…</pre>
      </div>
    </div>

    <!-- Both of these are lists of numbered rules, not flat objects: the CLI
         path is `policy prefix-list <name> rule <seq> …`, and a mask that wrote
         `policy prefix-list <name> prefix …` was a section in which nothing
         could be created at all. The list is picked once, above, the way a
         WireGuard interface is. -->
    <div id="view-routepolicy" class="hidden">

      <div class="tabpane hidden" data-tab="prefix">
        <div class="toolbar">
          <label class="inline"><span>List</span><select id="pllist-pick"></select></label>
          <label class="inline"><span>New list</span><input id="plnew" placeholder="e.g. customer-prefixes" style="max-width:14rem"></label>
          <span class="spacer"></span>
          <button class="btn" id="togglepl" disabled data-config-loading aria-busy="true" title="Loading configuration…">New rule</button>
        </div>
        <div class="card addpanel hidden" id="addplpanel"></div>
        <div id="pllist"></div>
      </div>

      <div class="tabpane hidden" data-tab="maps">
        <div class="toolbar">
          <label class="inline"><span>Map</span><select id="rmlist-pick"></select></label>
          <label class="inline"><span>New map</span><input id="rmnew" placeholder="e.g. export-transit" style="max-width:14rem"></label>
          <span class="spacer"></span>
          <button class="btn" id="togglerm" disabled data-config-loading aria-busy="true" title="Loading configuration…">New rule</button>
        </div>
        <div class="card"><h3>Map</h3><div class="grid" id="rmglobal"></div></div>
        <div class="card addpanel hidden" id="addrmpanel"></div>
        <div id="rmlist"></div>
      </div>

      <div class="tabpane hidden" data-tab="pbr">
        <div class="section">
          <h3>Rules</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglepbr" disabled data-config-loading aria-busy="true" title="Loading configuration…">New rule</button>
        </div>
        <div class="card addpanel hidden" id="addpbrpanel"></div>
        <div id="pbrlist"></div>
        <div class="card">
          <h3>In the kernel</h3><pre class="out" id="show-pbr">…</pre>
        </div>
      </div>
    </div>

    <div id="view-system" class="hidden">
      <div id="react-system-health"></div>
      <div id="react-system-updates"></div>
      <div class="card"><h3>Identity</h3><div class="grid" id="sys-ident"></div></div>
      <div class="section">
        <h3>Kernel parameters</h3>
        <span class="spacer"></span>
        <button class="btn" id="togglesysctl" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
      </div>
      <div class="card addpanel hidden" id="addsysctlpanel"></div>
      <div id="sysctllist"></div>
      <p class="lede" style="margin:var(--space-3) 0 var(--space-6)">Only <code>net.*</code> and <code>vm.*</code> parameters are allowed.</p>
      <details class="ledemore"><summary>Details</summary><p>For example, <code>net.ipv4.ip_nonlocal_bind</code> permits binding an address not held locally.</p></details>
      <div class="card">
        <h3>Fleet enrollment</h3>
        <p class="lede">Optional outbound management with a provisioned client identity and a pinned command-signing key.</p>
      <details class="ledemore"><summary>Details</summary><p>Leave unconfigured for standalone operation. Remove the complete fleet section in the configuration editor to disconnect.</p></details>
        <div class="grid" id="sys-fleet"></div>
        <button class="btn" id="disconnect-fleet">Disconnect fleet</button>
      </div>
      <div class="card">
        <h3>Update channel</h3>
        <p class="lede" style="margin:0 0 var(--space-4)">
          Select a download channel and its trusted signing key. Unsigned or untrusted images are refused.
        </p>
        <div class="grid" id="sys-update"></div>
      </div>
      <div class="section">
        <h3>Update channels</h3>
        <span class="spacer"></span>
        <button class="btn" id="toggleupchan" disabled data-config-loading aria-busy="true" title="Loading configuration…">New channel</button>
      </div>
      <p class="lede inset" style="margin:0 0 var(--space-4)">Each channel has its own signing key.</p>{subscription_details}
      <div class="card addpanel hidden" id="addupchanpanel"></div>
      <div id="upchanlist"></div>{subscription_card}
      <div class="card"><h3>Version</h3><pre class="out" id="sysshow">…</pre></div>
    </div>

    <!-- Interior routing. One view, one tab per protocol: an appliance that
         speaks seven of them must not stack seven forms on one scroll, and the
         rail lists the same seven so either way in lands on the same page. -->
    <div id="view-routing" class="hidden">

      <div class="tabpane hidden" data-tab="static">
        <div class="section">
          <h3>Routes</h3>
          <span class="spacer"></span>
          <button class="btn" id="toggleroute" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
        </div>
        <div class="card addpanel hidden" id="addroutepanel"></div>
        <div id="routelist"></div>
        <div class="card"><h3>Live state</h3><pre class="out" id="routeshow">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="bgp">
        <div class="card"><div class="grid" id="bgpglobal"></div></div>
        <div class="section">
          <h3>Aggregates</h3>
          <span class="spacer"></span>
          <button class="btn" id="toggleagg" disabled data-config-loading aria-busy="true" title="Loading configuration…">New aggregate</button>
        </div>
        <p class="lede inset" style="margin:0 0 var(--space-4)">One prefix announced in place of the more specific ones inside it.</p>
      <details class="ledemore"><summary>Details</summary><p>Summary-only suppresses those; without it both go out, which is a bigger table for the same reachability.</p></details>
        <div class="card addpanel hidden" id="addaggpanel"></div>
        <div id="agglist"></div>
        <div class="section">
          <h3>Route origin authorisations</h3>
          <span class="spacer"></span>
          <button class="btn" id="toggleroa" disabled data-config-loading aria-busy="true" title="Loading configuration…">New authorisation</button>
        </div>
        <p class="lede inset" style="margin:0 0 var(--space-4)">Which AS may originate a prefix, stated locally rather than fetched from a validator.</p>
      <details class="ledemore"><summary>Details</summary><p>Useful where there is no RTR server to ask.</p></details>
        <div class="card addpanel hidden" id="addroapanel"></div>
        <div id="roalist"></div>
        <div class="section">
          <h3>Neighbours</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglebgp" disabled data-config-loading aria-busy="true" title="Loading configuration…">New neighbour</button>
        </div>
        <div class="card addpanel hidden" id="addbgppanel"></div>
        <div id="bgplist"></div>
        <div class="card"><h3>Sessions</h3><pre class="out" id="bgpshow">…</pre></div>
        <div class="card"><h3>Routes received</h3><pre class="out" id="bgproutes">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="ospf">
        <div class="card"><div class="grid" id="igp-ospf"></div></div>
        <div class="card"><h3>Neighbours</h3><pre class="out" id="show-ospf">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="ospf3">
        <div class="card"><div class="grid" id="igp-ospf3"></div></div>
        <div class="card"><h3>Neighbours</h3><pre class="out" id="show-ospf3">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="isis">
        <div class="card"><div class="grid" id="igp-isis"></div></div>
        <div class="card"><h3>Adjacencies</h3><pre class="out" id="show-isis">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="spb">
        <div class="card"><div class="grid" id="igp-spb"></div></div>
        <p class="lede inset" style="margin:0 0 var(--space-4)">A bridge needs a system ID, its ports and at least one VID; services ride on an SPBM B-VID.</p>
      <details class="ledemore"><summary>Details</summary><p>SPB ports carry no zone and are not IS-IS interfaces. An SPBM B-VID carries I-SID services in MAC-in-MAC; an SPBV VID is a VLAN with its own SPVID, bridged over shortest-path trees.</p></details>
        <div class="section">
          <h3>Ports</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglespbif" disabled data-config-loading aria-busy="true" title="Loading configuration…">New port</button>
        </div>
        <div class="card addpanel hidden" id="addspbifpanel"></div>
        <div id="spbiflist"></div>
        <div class="section">
          <h3>VIDs</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglespbvid" disabled data-config-loading aria-busy="true" title="Loading configuration…">New VID</button>
        </div>
        <div class="card addpanel hidden" id="addspbvidpanel"></div>
        <div id="spbvidlist"></div>
        <div class="section">
          <h3>Services</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglespbsvc" disabled data-config-loading aria-busy="true" title="Loading configuration…">New service</button>
        </div>
        <div class="card addpanel hidden" id="addspbsvcpanel"></div>
        <div id="spbsvclist"></div>
        <div class="section">
          <h3>Attachments</h3>
          <span class="spacer"></span>
          <label class="inline"><span>on</span><select id="spbattachon"></select></label>
          <button class="btn" id="togglespbatt" disabled data-config-loading aria-busy="true" title="Loading configuration…">New attachment</button>
        </div>
        <div class="card addpanel hidden" id="addspbattpanel"></div>
        <div id="spbattlist"></div>
        <div class="section">
          <h3>SPBV addresses</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglespbmac" disabled data-config-loading aria-busy="true" title="Loading configuration…">New address</button>
        </div>
        <div class="card addpanel hidden" id="addspbmacpanel"></div>
        <div id="spbmaclist"></div>
        <div class="card"><h3>Instance</h3><pre class="out" id="show-spb">…</pre></div>
        <div class="card"><h3>Adjacencies</h3><pre class="out" id="show-spb-adj">…</pre></div>
        <div class="card"><h3>Forwarding database</h3><pre class="out" id="show-spb-fdb">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="rip">
        <div class="card"><div class="grid" id="igp-rip"></div></div>
        <div class="card"><h3>State</h3><pre class="out" id="show-rip">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="ripng">
        <div class="card"><div class="grid" id="igp-ripng"></div></div>
        <div class="card"><h3>State</h3><pre class="out" id="show-ripng">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="babel">
        <div class="card"><div class="grid" id="igp-babel"></div></div>
        <div class="section">
          <h3>Link costs</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglebabelif" disabled data-config-loading aria-busy="true" title="Loading configuration…">New link cost</button>
        </div>
        <div class="card addpanel hidden" id="addbabelifpanel"></div>
        <div id="babeliflist"></div>
        <div class="card"><h3>State</h3><pre class="out" id="show-babel">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="bfd">
        <div class="card"><div class="grid" id="igp-bfd"></div></div>
        <div class="card"><h3>Sessions</h3><pre class="out" id="show-bfd">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="multicast">
        <div class="card"><div class="grid" id="mcastform"></div></div>
        <p class="lede inset" style="margin:0 0 var(--space-4)">Configure a querier within each segment and PIM between segments.</p>
      <details class="ledemore"><summary>Details</summary><p>Sparse mode needs a rendezvous point; add every PIM link as a multicast interface below.</p></details>
        <div class="section">
          <h3>Interfaces</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglemcastif" disabled data-config-loading aria-busy="true" title="Loading configuration…">New</button>
        </div>
        <div class="card addpanel hidden" id="addmcastifpanel"></div>
        <div id="mcastiflist"></div>
        <div class="card">
          <h3>Forwarding cache</h3><pre class="out" id="show-multicast">…</pre>
        </div>
      </div>

      <div class="tabpane hidden" data-tab="vrf">
        <div class="section">
          <h3>Instances</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglevrf" disabled data-config-loading aria-busy="true" title="Loading configuration…">New VRF</button>
        </div>
        <div class="card addpanel hidden" id="addvrfpanel"></div>
        <div id="vrflist"></div>
        <div class="card"><h3>Instances</h3><pre class="out" id="show-vrf">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="filters">
        <div class="card"><div class="grid" id="redistfilters"></div></div>
        <!-- What these settings decide, read back: the table is the outcome of
             what was let in. Same command as the Routing table tab, which is
             the point — that tab asks what the box knows, this one asks what
             these filters did to it. -->
        <div class="card"><h3>Live state</h3><pre class="out" id="filtershow">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="table">
        <div class="card"><h3>Routing table</h3><pre class="out" id="igpshow">…</pre></div>
      </div>
    </div>

    <!-- Fourteen services on one scroll was a list, not a page. They group the
         way an operator thinks about them: what answers questions, what lets
         you in, what hands out addresses, what publishes, what tells you. -->
    <div id="view-services" class="hidden">

      <div class="tabpane hidden" data-tab="resolution">
        <div class="card"><h3>DNS resolver</h3><div class="grid" id="svc-dns"></div></div>
        <div class="card"><h3>NTP · appliance clock and optional LAN service</h3>
          <p class="lede">Upstreams synchronise this appliance; leave empty for image defaults.</p>
      <details class="ledemore"><summary>Details</summary><p>LAN serving (<code>serve-on</code>) is optional and not required for clock synchronisation.</p></details>
          <p class="lede">Restrict <code>allow-from</code> to trusted LANs. Never expose NTP to <code>0.0.0.0/0</code> or <code>::/0</code>.</p>
          <div class="grid" id="svc-ntp"></div></div>
      </div>

      <div class="tabpane hidden" data-tab="management">
        <div class="card"><h3>SSH access</h3><div class="grid" id="svc-ssh"></div></div>
        <div class="card"><h3>Web console</h3><div class="grid" id="svc-web"></div></div>
        <div class="card"><h3>SNMP (read-only)</h3><div class="grid" id="svc-snmp"></div></div>
        <div class="card"><h3>LLDP</h3><div class="grid" id="svc-lldp"></div></div>
      </div>

      <div class="tabpane hidden" data-tab="addressing">
        <div class="card"><h3>DHCP relay</h3><div class="grid" id="svc-dhcprelay"></div></div>
        <div class="card"><h3>PPPoE server</h3><div class="grid" id="svc-pppoeserver"></div></div>
        <div class="section">
          <h3>PPPoE subscribers</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglepppoeuser" disabled data-config-loading aria-busy="true" title="Loading configuration…">New subscriber</button>
        </div>
        <div class="card addpanel hidden" id="addpppoeuserpanel"></div>
        <div id="pppoeusers"></div>
        <div class="card"><h3>Dynamic DNS</h3><div class="grid" id="svc-dyndns"></div></div>
        <div class="card"><h3>mDNS reflector</h3><div class="grid" id="svc-mdns"></div></div>
      </div>

      <div class="tabpane hidden" data-tab="publishing">
        <div class="section">
          <h3>Reverse proxy</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglerp" disabled data-config-loading aria-busy="true" title="Loading configuration…">New frontend</button>
        </div>
        <div class="card addpanel hidden" id="addrppanel"></div>
        <div id="rplist"></div>

        <div class="section">
          <h3>Broadcast relays</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglebr" disabled data-config-loading aria-busy="true" title="Loading configuration…">New relay</button>
        </div>
        <div class="card addpanel hidden" id="addbrpanel"></div>
        <div id="brlist"></div>

        <div class="card"><h3>Captive portal</h3><div class="grid" id="svc-portal"></div></div>
        <div class="card"><h3>Who is admitted</h3><pre class="out" id="portalshow">…</pre></div>
        <div class="card"><h3>Port mapping (NAT-PMP)</h3><div class="grid" id="svc-portmap"></div></div>
        <div class="card"><h3>Mappings open now</h3><pre class="out" id="portmapshow">…</pre></div>
      </div>

      <div class="tabpane hidden" data-tab="notification">
        <div class="card">
          <h3>Alerts</h3>
          <p class="lede" style="margin-bottom:var(--space-4)">
            Webhooks are a space-separated list; the mail relay below is optional.
          </p>
          <div class="grid" id="svc-alerts"></div>
        </div>
        <div class="card"><h3>Alert mail</h3><div class="grid" id="svc-alertmail"></div></div>
        <div class="card">
          <h3>Flow export (IPFIX)</h3>
          <p class="lede" style="margin:0 0 var(--space-4)">Every connection this box tracks, shipped to a collector as RFC 7011 records.</p>
      <details class="ledemore"><summary>Details</summary><p>What is sent is the change since the last export, not a running total — a collector sums what it receives.</p></details>
          <div class="grid" id="svc-flow"></div>
        </div>

        <div class="section">
          <h3>Syslog collectors</h3>
          <span class="spacer"></span>
          <button class="btn" id="togglesl" disabled data-config-loading aria-busy="true" title="Loading configuration…">New collector</button>
        </div>
        <div class="card addpanel hidden" id="addslpanel"></div>
        <div id="sllist"></div>
      </div>
    </div>

    <div id="view-trace" class="hidden">
      <!-- A form that stays open is a card in the page, not the drawer: the
           drawer is fixed to the right edge and would sit on top of the answer
           below it. -->
      <div class="card">
        <div class="grid">
        <label class="field"><span>Arrives on</span><select id="tr-iface"></select></label>
        <label class="field w-s"><span>Protocol</span>
          <select id="tr-proto">
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
            <option value="icmp">icmp</option>
            <option value="icmpv6">icmpv6</option>
            <option value="gre">gre</option>
            <option value="esp">esp</option>
          </select>
        </label>
        <label class="field"><span>Source</span><input id="tr-src" placeholder="10.0.0.5"></label>
        <label class="field"><span>Destination</span><input id="tr-dst" placeholder="10.9.0.10"></label>
        <label class="field w-s"><span>Port</span>
          <input id="tr-port" type="number" inputmode="numeric" min="0" max="65535" placeholder="443">
        </label>
        </div>
        <button class="btn primary" id="runtrace" style="margin-top:var(--space-4)">Trace</button>
      </div>
      <div class="card"><h3>Answer</h3><pre class="out" id="traceout">Not asked yet.</pre></div>
    </div>

    <div id="view-log" class="hidden">
      <!-- A line of controls above the thing they narrow, not a drawer: the
           panel that slides in from the right is for a form that is normally
           closed, and one left open would cover the log it is filtering. -->
      <div class="toolbar">
        <label class="inline"><span>Contains</span>
          <input id="lg-q" size="24" placeholder="address, reason or port">
        </label>
        <label class="inline"><span>Verdict</span>
          <select id="lg-verdict">
            <option value="">any</option>
            <option value="drop">dropped</option>
            <option value="reject">rejected</option>
          </select>
        </label>
        <label class="inline"><span>Period</span>
          <select id="lg-window">
            <option value="">last 200 lines</option>
            <option value="15m">last 15 minutes</option>
            <option value="1h">last hour</option>
            <option value="6h">last 6 hours</option>
            <option value="24h">last day</option>
            <option value="7d">last week</option>
          </select>
        </label>
        <label class="inline"><span>Show</span>
          <select id="lg-show">
            <option value="table">refusals</option>
            <option value="raw">every line</option>
          </select>
        </label>
        <span class="spacer"></span>
        <button class="btn" id="runlog">Read</button>
      </div>
      <div class="card">
        <h3 id="logheading">Refused packets</h3>
        <p class="lede" style="margin:0 0 var(--space-3)">The data plane writes a line for every packet it turns away.</p>
      <details class="ledemore"><summary>Details</summary><p>This reads them back out of the journal, so traffic that is disappearing can be found without a shell on the appliance.</p></details>
        <div id="loglist"><p class="empty">Not read yet.</p></div>
      </div>
    </div>

    <div id="view-capture" class="hidden">
      <!-- A form that stays open is a card in the page, not the drawer: the
           drawer is fixed to the right edge and would sit on top of the answer
           below it. -->
      <div class="card">
        <div class="grid">
        <label class="field"><span>Interface</span><select id="cap-iface"></select></label>
        <label class="field"><span>Filter</span><input id="cap-filter" placeholder="tcp port 443"></label>
        <!-- Both are bounded by the appliance, so the boxes are bounded too:
             the arrow keys step through the range and 600 seconds cannot be
             typed into a field the capture would refuse. -->
        <label class="field w-s"><span>Packets</span>
          <input id="cap-count" type="number" inputmode="numeric" min="1" max="500" value="50">
        </label>
        <label class="field w-s"><span>Seconds</span>
          <span class="num">
            <input id="cap-secs" type="number" inputmode="numeric" min="1" max="60" value="10">
            <span class="unit">s</span>
          </span>
        </label>
        </div>
        <button class="btn primary" id="runcapture" style="margin-top:var(--space-4)">Capture</button>
      </div>
      <div class="card"><h3>Output</h3><pre class="out" id="capout">Not run yet.</pre></div>
    </div>

    <div id="view-config" class="hidden">
      <div id="react-config"></div>
      <div class="card">
        <h3>Revisions</h3>
        <p class="lede" style="margin:0 0 var(--space-3)">
          Every save archives a revision. Rolling back stages the change like any
          other, so it lands only when you apply it.
        </p>
        <div class="tblwrap"><table id="revtable"></table></div>
      </div>
    </div>

    <div id="view-stack" class="hidden">
      <div class="card">
        <h3>Members</h3>
        <p id="stack-sync-note" class="note hidden" role="status"></p>
        <div class="tblwrap"><table id="stacktable"></table></div>
        <p class="lede" style="margin:var(--space-3) 0 0">A member is a <code>system config-sync peer</code> — the boxes this one already pushes its running config to.</p>
      <details class="ledemore"><summary>Details</summary><p>Selecting one points the read-only views at it; configuration is always applied here and synced on commit.</p></details>
      </div>
    </div>

    <div id="view-panel" class="hidden">
      <div class="card">
        <pre class="out" id="panel">…</pre>
      </div>
    </div>
  </main>
</div>

<dialog id="editor" aria-labelledby="editortitle">
  <h3 style="margin:0 0 .8rem" id="editortitle">Rule</h3>
  <!-- The fields are built from the same table the add panel uses, so a rule
       cannot be creatable with a setting that is not editable afterwards. -->
  <!-- The same markup every field in a mask has, because this one now sits in
       one: a `.field` whose label is a `<span>`. It was a `<div>` with a
       `<label for>` beside it, and anything walking the mask's fields for their
       names — the browser suite does — found a field with no name in it. -->
  <label class="field w-m" id="r-namefield"><span>Name</span><input id="r-name" placeholder="e.g. allow-https" aria-describedby="editorerr" aria-errormessage="editorerr"></label>
  <!-- `flush`, because a modal has no margin column: the group headings go
       back above what they name, and nothing is pushed sideways to line up
       with a gutter that is not there. -->
  <div class="flush" id="editorfields"></div>
  <p id="editorerr" class="err"></p>
  <div class="row" style="margin-top:.9rem">
    <button class="btn primary" id="applysave">Stage</button>
    <button class="btn" id="cancel">Cancel</button>
    <!-- The same "More settings" control the add panel carries, placed by
         `openEditor`. Emptied and refilled each open so a second edit does not
         inherit the first rule's button. -->
    <span id="editormore"></span>
  </div>
</dialog>

<dialog id="result" aria-labelledby="resulttitle">
  <h3 style="margin:0 0 var(--space-4)" id="resulttitle">Applied</h3>
  <div id="resultout"></div>
  <div class="row" style="margin-top:.9rem"><button class="btn" id="resultclose">Close</button></div>
</dialog>

<!-- The jump palette. Sixty-nine pages behind a rail of categories is two
     clicks to anywhere and a guess at which category holds what you want; this
     is the way in for an operator who knows the page's name and not its box.
     One flat, searchable list of every editable view and every live panel,
     opened with Cmd/Ctrl-K, driven by the arrows and Enter, closed with Esc.
     It reuses the rail's own activation — `goto` for a view, the panel swap for
     a look — so there is one code path to a page however you reach it. -->
<dialog id="palette" aria-label="Jump to a page or setting">
  <input id="paletteq" placeholder="Jump to a page or setting…" autocomplete="off"
         role="combobox" aria-controls="palettelist" aria-expanded="true">
  <div id="palettelist" role="listbox" aria-label="Pages and settings"></div>
</dialog>

<script data-sentinel-react>
{react_js}
</script>
<script>
"use strict";
const NAV = [
{nav}];
const GRAPHS = [
{graphs}];

const $ = (id) => document.getElementById(id);
const KEY = "sentinel-token";
let token = sessionStorage.getItem(KEY) || "";
// Who is signed in and what they may do. A read-only account must not be shown
// buttons that will be refused: the appliance would refuse them correctly, and
// the operator would learn their permission by being told no.
//
// Until the appliance has said which it is, the permission is "unknown" and
// is treated as read-only: a status call that failed must not hand a
// read-only account every write control. Least privilege until told otherwise.
let who = "";
let permission = "unknown";
const mayWrite = () => permission === "read-write";
// Re-runs the write gate whenever the page redraws a list: the lists rebuild
// themselves constantly, and a gate that ran once per view left every row's
// Edit and Delete enabled for a read-only account.
let gateObserver = null;
let view = "dashboard";
let panel = null;
let target = "";           // "" = this appliance, otherwise a stack member
// Account permission and selected-member context are separate. Both legacy
// staging and its shared render gate consume this reason; React keeps the same
// boundary through Host.canWrite + Host.remote, never a new permission grant.
const writeBlockReason = () => !mayWrite()
  ? "This account may read the configuration, not change it"
  : target ? "Peer view is read-only. Select this appliance to make changes."
           : "";
let timer = null;
let memberRead = null;
let memberReadAbort = null;
let memberReadEpoch = 0;
const history = new Map(); // counter -> recent values, for the sparklines
let lastCounters = null;
let lastCountersAt = 0;

// ---- plumbing ------------------------------------------------------------

async function api(path, opts, patience) {{
  // Every request is bounded, so that an appliance which is restarting — or a
  // `show` waiting on a daemon that will never answer — fails instead of
  // leaving the page spinning with nothing said. The bound is deliberately
  // generous: the first call after a boot re-executes the appliance's own
  // binary, and a bound that fires on a legitimately slow answer is worse than
  // no bound at all. It exists to turn a hang into a failure, not to police
  // latency.
  // Reading is quick; applying re-executes the appliance's own configure over
  // the whole batch, so it gets its own, longer patience.
  const seconds = patience || 30;
  const deadline = new AbortController();
  const requestToken = token;
  const signal = opts?.signal
    ? AbortSignal.any([deadline.signal, opts.signal]) : deadline.signal;
  const timer = setTimeout(() => deadline.abort(), seconds * 1000);
  let r;
  try {{
    r = await fetch(path, Object.assign({{
      headers: {{ Authorization: "Bearer " + requestToken }},
    }}, opts || {{}}, {{ signal }}));
  }} catch (e) {{
    clearTimeout(timer);
    throw new Error(e.name === "AbortError"
      ? "the appliance did not answer within " + seconds + " seconds"
      : "the appliance could not be reached: " + (e.message || e));
  }}
  clearTimeout(timer);
  if (r.status === 401) {{
    if (!signal.aborted && requestToken === token) signOut("That token was not accepted.");
    throw new Error("unauthorised");
  }}
  if (!r.ok) {{
    const body = await r.text();
    const failure = new Error(unwrapError(body) || body.trim() || ("HTTP " + r.status));
    failure.status = r.status;
    throw failure;
  }}
  return r;
}}

// The API reports a failure as {{"error": "…"}}. An operator should read the
// sentence, not the envelope it arrived in — a pane that prints the JSON is
// asking them to parse it themselves.
function unwrapError(body) {{
  try {{
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed.error === "string") return parsed.error.trim();
  }} catch (e) {{ /* plain text, which is the normal case */ }}
  return null;
}}

// A `show` against whichever member is selected. The proxy exists so one pane
// can drive the pair; pointing the browser at the peer directly would need its
// management port reachable from wherever the operator happens to be.
function showPath(p) {{
  if (!target) return p;
  return "/api/v1/stack/" + encodeURIComponent(target) + "/show/" +
         p.replace(/^\/api\/v1\/show\//, "");
}}

// A `show` answers in plain text, so a JSON object in the body is never output
// — it is the appliance saying the command failed, and it is raised as one.
async function text(path) {{
  const body = await (await api(showPath(path))).text();
  const failure = unwrapError(body);
  if (failure) throw new Error(failure);
  return body;
}}

async function configure(lines) {{
  const r = await api("/api/v1/configure", {{
    method: "POST",
    headers: {{ Authorization: "Bearer " + token, "Content-Type": "text/plain" }},
    body: lines.join("\n") + "\n",
  }}, 120);
  const reply = await r.json();
  if (reply.pending) setTransaction(reply.pending);
  return reply;
}}

function el(tag, attrs, kids) {{
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {{}})) {{
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n[k] = v;
    // Through the CSSOM, not the attribute: the page's Content-Security-Policy
    // admits only the style attributes written in the markup, by hash, and a
    // style attribute set from script is checked against exactly that list.
    else if (k === "style") n.style.cssText = v;
    else if (v !== null && v !== undefined) n.setAttribute(k, v);
  }}
  for (const kid of kids || []) n.append(kid);
  return n;
}}

// ---- counters ------------------------------------------------------------

// `show firewall statistics` prints `name  value` lines. Parsing the CLI's own
// output rather than adding a JSON endpoint keeps one source of truth: if the
// console can show a counter, the terminal shows the same number.
function parseCounters(out) {{
  const m = new Map();
  for (const line of out.split("\n")) {{
    const t = line.trim().match(/^([a-z0-9_]+)\s+(\d+)$/);
    if (t) m.set(t[1], Number(t[2]));
  }}
  return m;
}}

// Nine digits of packets is a number nobody reads at a glance. Grouped below a
// million, shortened above it — on a tile the magnitude is the answer, and the
// table below still carries the exact figure.
function count(n) {{
  if (n < 1e6) return n.toLocaleString();
  if (n < 1e9) return (n / 1e6).toFixed(n < 1e7 ? 2 : 1) + "M";
  return (n / 1e9).toFixed(2) + "G";
}}

function sparkline(canvas, values) {{
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const g = canvas.getContext("2d");
  g.scale(dpr, dpr);
  g.clearRect(0, 0, w, h);
  if (values.length < 2) return;
  const max = Math.max(1, ...values);
  const step = w / (values.length - 1);
  const y = (v) => h - 2 - (v / max) * (h - 6);
  const css = getComputedStyle(document.documentElement);
  const accent = css.getPropertyValue("--brand").trim() || "#2e96c4";
  g.beginPath();
  values.forEach((v, i) => (i ? g.lineTo(i * step, y(v)) : g.moveTo(0, y(v))));
  g.strokeStyle = accent; g.lineWidth = 1.6; g.stroke();
  g.lineTo(w, h); g.lineTo(0, h); g.closePath();
  g.globalAlpha = 0.13; g.fillStyle = accent; g.fill();
}}

// A chart with a time axis and honest holes. The sparkline above cannot draw a
// gap — it takes bare numbers — and a history whose gaps are drawn as a line
// through them is a history that lies about the hours the box was off.
function chart(canvas, series, opts) {{
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const g = canvas.getContext("2d");
  g.scale(dpr, dpr);
  g.clearRect(0, 0, w, h);
  const all = series.flatMap((s) => s.points);
  const times = all.map((p) => p.at);
  if (times.length < 2) {{
    g.fillStyle = getComputedStyle(document.documentElement)
      .getPropertyValue("--text-muted").trim() || "#888";
    g.font = "12px system-ui, sans-serif";
    g.fillText("not enough history yet", 8, h / 2);
    return;
  }}
  const t0 = Math.min(...times), t1 = Math.max(...times);
  const max = Math.max(1, ...all.map((p) => (p.value == null ? 0 : p.value)));
  const pad = 22;
  const x = (t) => pad + ((t - t0) / Math.max(1, t1 - t0)) * (w - pad - 6);
  const y = (v) => h - 16 - (v / max) * (h - 26);

  // A baseline and a top line, so the scale is readable without a full grid.
  const css = getComputedStyle(document.documentElement);
  g.strokeStyle = css.getPropertyValue("--border-subtle").trim() || "#ddd";
  g.lineWidth = 1;
  g.beginPath(); g.moveTo(pad, h - 16); g.lineTo(w - 6, h - 16); g.stroke();

  series.forEach((s, i) => {{
    g.beginPath();
    let drawing = false;
    for (const p of s.points) {{
      if (p.value == null) {{ drawing = false; continue; }}   // a gap stays a gap
      const px = x(p.at), py = y(p.value);
      if (drawing) g.lineTo(px, py); else {{ g.moveTo(px, py); drawing = true; }}
    }}
    g.strokeStyle = s.colour || (i === 0 ? "#4c8dff" : "#e0a458");
    g.lineWidth = 1.6;
    g.stroke();
  }});

  g.fillStyle = css.getPropertyValue("--text-muted").trim() || "#888";
  g.font = "11px system-ui, sans-serif";
  g.fillText(opts.top || "", 2, 12);
  g.fillText(new Date(t0 * 1000).toLocaleString(), pad, h - 4);
  const end = new Date(t1 * 1000).toLocaleString();
  g.fillText(end, Math.max(pad, w - 6 - g.measureText(end).width), h - 4);
}}

// Bytes per second, said the way a person reads it.
function perSecond(v) {{
  const units = ["B/s", "kB/s", "MB/s", "GB/s"];
  let n = v, i = 0;
  while (n >= 1000 && i < units.length - 1) {{ n /= 1000; i++; }}
  return n.toFixed(n < 10 && i > 0 ? 1 : 0) + " " + units[i];
}}

async function refreshHistory() {{
  const member = target;
  const res = $("historyres").value || "minute";
  const box = $("historycharts");
  if (member) {{
    box.textContent = "Historical metrics are stored locally. Select this appliance for its history; use the dashboard for live peer measurements.";
    return;
  }}
  let listing;
  try {{
    listing = await (await api("/api/v1/metrics")).json();
    if (member !== target) return;
  }} catch (e) {{
    if (member !== target) return;
    box.textContent = "";
    box.append(el("p", {{ class: "sub", text: "The appliance did not answer: " + e }}));
    return;
  }}
  const names = listing.series || [];
  if (!names.length) {{
    box.textContent = "";
    box.append(el("p", {{ class: "sub", text:
      "No history yet. Turn it on under System, then give it a few minutes — " +
      "a graph needs two samples before it is a line." }}));
    return;
  }}
  // Group an interface's two directions onto one chart: they are the same
  // question asked twice, and side by side they need two glances.
  const ifaces = new Set();
  for (const n of names) {{
    const m = /^iface\.(.+)\.(rx|tx)$/.exec(n);
    if (m) ifaces.add(m[1]);
  }}
  box.textContent = "";
  for (const iface of [...ifaces].sort()) {{
    const [rx, tx] = await Promise.all([
      api("/api/v1/metrics/" + res + "/iface." + iface + ".rx").then((r) => r.json()),
      api("/api/v1/metrics/" + res + "/iface." + iface + ".tx").then((r) => r.json()),
    ]);
    if (member !== target) return;
    const peak = Math.max(0, ...[...rx.points, ...tx.points]
      .map((p) => p.value || 0));
    const card = el("div", {{ class: "card" }}, [
      el("h3", {{ text: iface }}),
      el("p", {{ class: "sub", text: "in and out, peak " + perSecond(peak) }}),
    ]);
    const cv = el("canvas", {{ style: "height:120px" }});
    card.append(cv);
    box.append(card);
    chart(cv, [
      {{ points: rx.points, colour: "#4c8dff" }},
      {{ points: tx.points, colour: "#e0a458" }},
    ], {{ top: "in / out" }});
  }}
  if (names.includes("gauge.sessions")) {{
    const s = await (await api("/api/v1/metrics/" + res + "/gauge.sessions")).json();
    if (member !== target) return;
    const card = el("div", {{ class: "card" }}, [
      el("h3", {{ text: "Tracked connections" }}),
      el("p", {{ class: "sub", text: "how many flows the data plane held" }}),
    ]);
    const cv = el("canvas", {{ style: "height:120px" }});
    card.append(cv);
    box.append(card);
    chart(cv, [{{ points: s.points, colour: "#4c8dff" }}], {{ top: "connections" }});
  }}
}}

// The dashboard's top row: the size of the box, from what the appliance already
// answers. Each tile is one question an operator asks before anything else --
// how many links are up, how many routes are held, how many rules are written,
// how many flows are open. They are counted from the same `show` output the
// pages below use, so a tile can never disagree with the page it summarises.
function statTile(label, value, foot, colour) {{
  const t = el("div", {{ class: "stat" }});
  t.style.setProperty("--cat", colour);
  t.append(
    el("span", {{ class: "slabel", text: label }}),
    el("span", {{ class: "svalue", text: value }}),
    el("span", {{ class: "sfoot", text: foot || "" }}),
  );
  return t;
}}

// `ip -br`-style output: name, state, then addresses. Parsed rather than shown
// raw because the dashboard is a summary -- the raw form is one click away
// under Network, and duplicating it here would make two places to read.
function parseLinks(out) {{
  const links = [];
  for (const line of (out || "").split("\n")) {{
    const f = line.trim().split(/\s+/);
    if (f.length < 2 || f[0] === "lo") continue;
    const [name, state, ...addrs] = f;
    if (!/^(UP|DOWN|UNKNOWN)$/.test(state)) continue;
    links.push({{ name, state, addrs: addrs.filter((a) => a.includes("/") && !a.startsWith("fe80")) }});
  }}
  return links;
}}

async function refreshDashboardExtras() {{
  const stats = $("stats");
  const tiles = [];

  // Links.
  let links = [];
  try {{ links = parseLinks(await text("/api/v1/show/interfaces")); }} catch (e) {{}}
  const up = links.filter((l) => l.state === "UP").length;
  if (links.length) {{
    tiles.push(statTile("Interfaces", String(links.length),
      up + " up / " + (links.length - up) + " down", "#38bdf8"));
  }}
  const lt = $("dashlinks");
  lt.textContent = "";
  if (links.length) {{
    lt.append(el("tr", {{}}, [
      el("th", {{ text: "Interface" }}), el("th", {{ text: "State" }}), el("th", {{ text: "Address" }}),
    ]));
    for (const l of links.slice(0, 8)) {{
      lt.append(el("tr", {{}}, [
        el("td", {{ text: l.name }}),
        el("td", {{}}, [el("span", {{ class: "pill " + (l.state === "UP" ? "ok" : "warn"), text: l.state }})]),
        // One address per line. Joined with spaces they wrap mid-token at
        // whatever width the column happens to have, and a v6 address broken
        // inside a hex group cannot be read back or compared.
        el("td", {{ class: "val lines", text: l.addrs.join("\n") || "—" }}),
      ]));
    }}
  }}

  // Routes.
  let routes = [];
  try {{
    routes = (await text("/api/v1/show/ip/route")).split("\n").filter((l) => l.trim());
  }} catch (e) {{}}
  if (routes.length) tiles.push(statTile("Routes", String(routes.length), "in the kernel", "#a78bfa"));
  const rt = $("dashroutes");
  rt.textContent = "";
  for (const line of routes.slice(0, 8)) rt.append(el("tr", {{}}, [el("td", {{ class: "line", text: line }})]));
  if (!routes.length) rt.append(el("tr", {{}}, [el("td", {{ text: "No routes yet." }})]));

  // Rules, and which of them are carrying anything.
  try {{
    const fw = await text("/api/v1/show/firewall");
    const m = fw.match(/rules \((\d+)\)/);
    if (m) tiles.push(statTile("Firewall rules", m[1], "written", "#f59e0b"));
  }} catch (e) {{}}
  const rr = $("dashrules");
  rr.textContent = "";
  try {{
    const hits = (await text("/api/v1/show/firewall/hits")).split("\n").filter((l) => l.trim());
    for (const line of hits.slice(0, 9)) rr.append(el("tr", {{}}, [el("td", {{ class: "line", text: line }})]));
  }} catch (e) {{
    // A rule-hit table needs the agent's socket; saying so beats an empty box.
    rr.append(el("tr", {{}}, [el("td", {{ text: "The data plane did not answer: " + (e.message || e) }})]));
  }}

  // Open flows.
  try {{
    const flows = await text("/api/v1/show/firewall/flows");
    const m = flows.match(/(\d+)\s+flow/);
    if (m) tiles.push(statTile("Connections", m[1], "tracked right now", "#34d399"));
  }} catch (e) {{}}

  stats.textContent = "";
  for (const t of tiles) stats.append(t);

  // What the box itself is.
  const sys = $("dashsystem");
  sys.textContent = "";
  try {{
    const v = await text("/api/v1/show/version");
    // Every line the appliance reports, not a fixed count of them: `show
    // version` decides what identifies this box, and a console that keeps the
    // first six silently drops the seventh the day somebody adds one. It cost
    // exactly that — the data-at-rest line was invisible here for a release.
    for (const line of v.split("\n").filter((l) => l.trim())) {{
      const [k, ...rest] = line.split(/:\s+/);
      sys.append(el("tr", {{}}, [el("td", {{ text: k }}), el("td", {{ class: "val", text: rest.join(": ") }})]));
    }}
  }} catch (e) {{}}

  // The last thing that happened, so the page ends with news rather than a table.
  try {{
    const log = await text("/api/v1/show/firewall/log");
    $("dashlog").textContent = log.split("\n").slice(-12).join("\n") || "Nothing logged yet.";
  }} catch (e) {{ $("dashlog").textContent = "The log could not be read: " + (e.message || e); }}
}}

// Everything below the React dashboard lives in a collapsed "System details"
// section: the units, tiles, routes, log and counters it polls every five
// seconds are a dozen `show` calls and their child processes, spent on a
// section nobody had open, or a tab nobody was looking at.
function dashboardDetailsVisible() {{
  const details = document.querySelector(".dashboard-details");
  return view === "dashboard" && !!details && details.open &&
    document.visibilityState === "visible";
}}

// Saved rules the boot ran as the previous version enforced them (audit
// 2026-11-27 P0-2): the same sentence `show system` prints, until a commit
// that fixes them clears it. Anything but a list of strings shows nothing.
let bootWarningsRead = false;
function renderBootWarnings(warnings) {{
  bootWarningsRead = true;
  const bar = $("bootwarn");
  const lines = Array.isArray(warnings) ? warnings.filter((w) => typeof w === "string" && w) : [];
  bar.textContent = lines.length
    ? "Saved firewall rules this version refuses; the boot ran them as the previous version did:\n" +
      lines.map((w) => "- " + w).join("\n") +
      "\nFix each rule and commit. Until then commit and save refuse them."
    : "";
  bar.className = "err" + (lines.length ? "" : " hidden");
}}

async function refreshDashboard() {{
  const details = document.querySelector(".dashboard-details");
  // This compatibility disclosure combines local account/status and several
  // independent show calls. Never label its local status as peer diagnostics;
  // selected-member measurements and health are owned by React above it.
  if (details) details.hidden = !!target;
  const bootwarn = $("bootwarn");
  if (target) {{
    // The warning is this box's; a selected member's status is not read here.
    bootwarn.className = "err hidden";
    if (permission === "unknown") learnPermission();
    return;
  }}
  const detailed = dashboardDetailsVisible();
  // Collapsed, the one thing still worth asking is who is signed in (and the
  // box's name for the rail), and only until the appliance has said. The boot
  // warnings are asked once per sign-in even so -- a password sign-in already
  // knows the permission -- and again while one shows, until it is fixed.
  if (!detailed && permission !== "unknown" && bootWarningsRead &&
      bootwarn.classList.contains("hidden")) return;
  // Services first: a red unit explains every strange number below it.
  try {{
    const s = await (await api("/api/v1/status")).json();
    // The rail names the box being driven. It used to be written to an element
    // that does not exist, which threw before the services below were rendered
    // — the dashboard's top half was empty and nothing said why.
    $("navhost").textContent = s.hostname || "appliance console";
    // After a reload the console holds a token and nothing else, so who it is
    // signed in as comes back from the appliance rather than being remembered.
    if (s.you) {{
      who = s.you.user || "";
      permission = s.you.permission || "unknown";
      renderWho();
    }}
    renderBootWarnings(s.boot_warnings);
    const out = $("services");
    out.textContent = "";
    for (const [name, state] of Object.entries(s.services || {{}})) {{
      const up = state === "active";
      out.append(el("div", {{ class: "kpi" }}, [
        el("span", {{ class: "klabel", text: name }}),
        el("div", {{ class: "metric " + (up ? "ok" : "err") }}, [
          el("span", {{ class: "dot " + (up ? "up" : "down") }}),
          document.createTextNode(state),
        ]),
        el("span", {{ class: "kfoot", text: up ? "running" : "not running" }}),
      ]));
    }}
  }} catch (e) {{ /* the counters below still work; the pill shows the failure */ }}
  if (!detailed) return;

  // The tiles and tables above the graphs, each from its own `show`.
  // Not awaited: the tiles come from six separate `show` calls and the graphs
  // below must not wait on the slowest of them. A rejection here would
  // otherwise be an unhandled one -- a dashboard that quietly stops filling in.
  refreshDashboardExtras().catch((e) => {{
    $("stats").textContent = "";
    $("stats").append(el("div", {{ class: "card", text: "The summary could not be read: " + (e.message || e) }}));
  }});

  let counters;
  try {{ counters = parseCounters(await text("/api/v1/show/firewall/statistics")); }}
  catch (e) {{
    // Leaving the tiles up would be the console showing a minute-old number as
    // this second's, which is the one thing a throughput view must not do.
    $("counters").textContent = "";
    $("graphs").textContent = "";
    $("graphs").append(el("div", {{ class: "card", text:
      "The data plane's counters could not be read: " + (e.message || e) }}));
    lastCounters = null;
    lastCountersAt = 0;
    return;
  }}

  // Polls can be delayed or triggered early by an apply. A delta is a rate
  // only after dividing by the measured interval; resets start a new series.
  const observedAt = performance.now();
  const elapsed = lastCountersAt ? (observedAt - lastCountersAt) / 1000 : 0;
  for (const g of GRAPHS) {{
    const now = counters.get(g.c) || 0;
    const prev = lastCounters ? (lastCounters.get(g.c) || 0) : null;
    if (prev !== null && now < prev) history.delete(g.c);
    else if (prev !== null && elapsed > 0) {{
      const series = history.get(g.c) || [];
      series.push((now - prev) / elapsed);
      while (series.length > 60) series.shift();
      history.set(g.c, series);
    }}
  }}
  lastCounters = counters;
  lastCountersAt = observedAt;

  const box = $("graphs");
  box.textContent = "";
  for (const g of GRAPHS) {{
    const series = history.get(g.c) || [];
    const canvas = el("canvas", {{}});
    const rate = series.length ? series[series.length - 1] : null;
    box.append(el("div", {{ class: "kpi" }}, [
      el("span", {{ class: "klabel", text: g.l }}),
      el("div", {{ class: "metric" }}, [
        document.createTextNode(count(counters.get(g.c) ?? 0)),
        el("small", {{ text: rate === null ? "" : "+" + count(rate) + "/s" }}),
      ]),
      canvas,
      el("span", {{ class: "kfoot", text: "since the data plane started" }}),
    ]));
    sparkline(canvas, series);
  }}

  const table = $("counters");
  const all = $("allcounters").checked;
  table.textContent = "";
  table.append(el("tr", {{}}, [el("th", {{ text: "counter" }}), el("th", {{ text: "value" }})]));
  for (const [name, value] of counters) {{
    if (!all && value === 0) continue;
    table.append(el("tr", {{ class: value === 0 ? "zero" : "" }}, [
      el("td", {{ text: name }}),
      el("td", {{ class: "num", text: String(value) }}),
    ]));
  }}
}}

// ---- rules ---------------------------------------------------------------

// The rule list is read out of the running configuration, which is the same text
// `show configuration` prints — so the table can never list a rule the appliance
// does not have.
// The zones an interface names — the vocabulary every zone field offers, so a
// zone can be chosen rather than spelled. A name typed by hand is the commonest
// way a rule ends up pointing at a zone that does not exist.
function zoneNames(ls) {{
  const zones = new Set();
  for (const l of ls) {{
    if (l.path[0] === "interface" && l.path[l.path.length - 1] === "zone") zones.add(l.value);
    // The clients of a VPN or PPPoE server can be all there is in a zone.
    if (["vpn openconnect", "services pppoe-server"].includes(l.node)
        && l.path[l.path.length - 1] === "zone") zones.add(l.value);
    if (l.path[0] === "firewall" && l.path[1] === "zone") zones.add(l.path[2]);
  }}
  return [...zones].filter(Boolean).sort();
}}

// Rules come out of the running configuration, so the list can never show a
// rule the appliance does not have.
function parseRules(leaves) {{
  const rules = new Map();
  for (const l of leaves) {{
    if (l.path[0] !== "firewall" || l.path[1] !== "rule" || l.path.length < 4) continue;
    const name = l.path[2];
    if (!rules.has(name)) rules.set(name, {{ name }});
    rules.get(name)[l.path.slice(3).join(" ")] = l.value;
  }}
  return [...rules.values()];
}}

async function refreshRules() {{
  const ls = await leaves();
  const zones = zoneNames(ls);
  // The same field table the editor uses, so a rule cannot be made with a
  // setting it cannot later be changed by.
  renderAddPanel({{
    addId: "addrulepanel", toggleId: "togglerule", toggleLabel: "New rule",
    noun: "Firewall rule", nameHint: "web-in", form: FORMS.rule,
    fields: ruleFields(zones),
    path: (n) => `firewall rule ${{n}}`,
  }});

  const globals = fieldsOf(ls, "firewall global");
  // The current value used to be parked in a dataset attribute nothing read,
  // so the one control that says what happens to unmatched traffic showed
  // "(unchanged)" and nothing else.
  $("defaultpolicy").value = "";
  $("defaultpolicy").options[0].textContent =
    "(now: " + (globals["default-action"] || "unset") + ")";

  const rules = parseRules(ls);
  // What each accept rule is currently carrying. Attribution, not a hardware
  // counter — and a rule that drops leaves no flow behind, so only accept rules
  // can be counted this way. The column says so rather than showing a zero that
  // reads as "never matched".
  let hits = {{}};
  let hitsAnswered = false;
  try {{
    const h = await (await api("/api/v1/rule-hits")).json();
    hitsAnswered = !!h.answered;
    for (const r of h.rules || []) hits[r.name] = r;
  }} catch (e) {{ /* the rules still render; the column just says nothing */ }}

  const list = $("rulelist");
  list.textContent = "";
  if (!rules.length) {{
    list.append(emptyState({{
      text: "No rules configured.",
      hint: "Until a rule says otherwise, traffic follows each zone's default action.",
      action: "Add a firewall rule", toggleId: "togglerule",
    }}));
  }} else {{
    const body = el("tbody", {{}});
    rules.forEach((r, i) => body.append(ruleRow(r, i, zones, hitsAnswered ? hits : null)));
    // Column heads in the words an operator would use for them. "In use" is the
    // live column: what each accept rule is carrying right now.
    const heads = [
      ["#", "Order of evaluation"], ["Action", ""], ["Name", ""],
      ["Traffic", "From zone → to zone, protocol and port; addresses and groups when the rule names them"],
      ["Schedule", "When the rule is open"],
      ["In use", "Connections each accept rule is carrying right now"],
      ["Notes", "Description and rate limit"], ["", ""],
    ];
    const table = el("table", {{ class: "otbl" }}, [
      el("thead", {{}}, [el("tr", {{}}, heads.map(([h, title]) => {{
        const th = el("th", {{ text: h }});
        th.setAttribute("scope", "col");
        if (title) th.title = title;
        return th;
      }}))]),
      body,
    ]);
    // A filter earns its place once the list no longer fits in one glance.
    if (rules.length > 6) list.append(tableFilter(body, "rule", rules.length));
    list.append(el("div", {{ class: "tblwrap" }}, [table]));
  }}
  // The rules are a list until you can see which of them the box is using.
  await showInto("rulesshow", "/api/v1/show/firewall/statistics");
}}

// A rule reads as what it does, then what it matches — the order an operator
// scans in. The action is a badge because it is the one field whose value
// changes the meaning of every other one, and its denials are told apart by the
// shape of that badge rather than by its hue.
function ruleRow(r, i, zones, hits) {{
  const action = r.action || "accept";
  // A disabled rule that reads like an active one is how an operator spends an
  // afternoon on a rule the firewall is not consulting.
  const off = r.disabled === "true";

  // What the rule matches, in the words it was written in. A group is the whole
  // point of the rule that names one, and the *zone* must not be shown in the
  // address position — a rule reading "any → lan" that actually matches one
  // address group on two ports is a rule nobody can audit.
  const source = r["source-group"] ? "group " + r["source-group"] : (r.source || "any");
  const dest = r["destination-group"] ? "group " + r["destination-group"]
                                      : (r.destination || "any");
  const ports = r["port-group"] ? "group " + r["port-group"] : (r.port || "any");
  // A port number an operator has to look up is a rule they cannot audit at a
  // glance: 443 reads as https for the same table the port field suggests from.
  const service = (!r["port-group"] && WELL_KNOWN_PORTS[Number(r.port)]) || "";
  const matchLine = (r.from || "any") + " → " + (r.to || "any") +
    (r.proto ? " · " + r.proto + "/" + ports : "");

  // The schedule is three settings; on a board it is one column — nobody reads
  // "days", "start" and "end" as three separate facts about a rule.
  const days = r["schedule days"], from = r["schedule start"], until = r["schedule end"];
  const open = (days || from || until)
    ? (days || "every day") + " " + (from || "00:00") + "–" + (until || "24:00")
    : "always";
  const note = [r.description, r.limit ? r.limit + "/s" : ""].filter(Boolean).join(" · ");

  const edit = el("button", {{ class: "btn", text: "Edit", onclick: () => openEditor(r, zones) }});
  const del = el("button", {{
    class: "btn danger", text: "Delete",
    onclick: () => stage("Delete firewall rule " + r.name, ["delete firewall rule " + r.name]),
  }});

  return el("tr", {{ class: action + (off ? " off" : "") }}, [
    el("td", {{ class: "mark ord", text: String(i + 1) }}),
    el("td", {{}}, [
      el("span", {{ class: "act " + action, text: action }}),
      ...(off ? [el("span", {{ class: "pill warn", text: "disabled" }})] : []),
    ]),
    el("td", {{}}, [el("span", {{ class: "val", text: r.name }})]),
    // The strong line is whichever half constrains something. A rule that
    // names addresses or groups is audited by them, so they lead and the
    // zones follow underneath. But most rules constrain only zones — and for
    // those the old order put "any → any" in bold with the entire meaning of
    // the rule (wan → lan · tcp/443) in the fine print. A line that restates
    // the default earns no place at all, let alone the lead.
    el("td", {{}}, (source === "any" && dest === "any")
      ? [
          el("span", {{ class: "val", text: matchLine }}),
          ...(service ? [el("span", {{ class: "sub", text: service }})] : []),
        ]
      : [
          el("span", {{ class: "val", text: source + " → " + dest }}),
          el("span", {{ class: "sub", text: matchLine + (service ? " (" + service + ")" : "") }}),
        ]),
    el("td", {{}}, [el("span", {{ class: "val dim", text: open }})]),
    el("td", {{}}, carrying(r, action, hits)),
    el("td", {{}}, [el("span", {{ class: "val dim", text: note || "—" }})]),
    el("td", {{ class: "end" }}, [edit, del]),
  ]);
}}

// What a rule is carrying, or an honest reason why that cannot be said.
//
// A rule that drops leaves no flow behind — the packet is gone — so a zero
// against one would read as "never matched" when it means "nothing got through
// here", which is what the rule is *for*. Showing a dash and saying why beats
// showing a number that invites somebody to delete the rule doing its job.
function carrying(r, action, hits) {{
  if (!hits) return [el("span", {{ class: "val dim", text: "—" }})];
  if (action !== "accept") {{
    return [el("span", {{ class: "sub", title:
      "A rule that drops leaves no flow to count. Nothing getting through is what it is for.",
      text: "not counted" }})];
  }}
  const h = hits[r.name];
  if (!h) return [el("span", {{ class: "val dim", text: "—" }})];
  if (h.flows === 0) {{
    return [el("span", {{ class: "pill warn", text: "nothing" }})];
  }}
  return [
    el("span", {{ class: "val", text: h.flows + (h.flows === 1 ? " flow" : " flows") }}),
    el("span", {{ class: "sub", text: h.packets.toLocaleString() + " packets" }}),
  ];
}}

// Every field a firewall rule has, in the order the CLI's own list gives them:
// what it does, what it matches, when it is open, and what it is called. The
// console offering seven of seventeen was the difference between "configure the
// firewall here" and "configure the easy part of it here" — a schedule, a group
// or a rate limit could be set from the terminal and then not even be visible.
//
// The zone vocabulary is passed in rather than typed: a rule naming a zone that
// does not exist is the commonest way one silently matches nothing.
//
// Grouped like every other mask on this appliance, and for the same reason:
// twenty boxes in one run under no heading is a form an operator fills in from
// the top rather than a rule they are writing. The order is the order the
// sentence goes in — what it does, what it matches, when it is open, how much
// it lets through, and what it is called.
const RULE_DAYS = [
  {{ value: "mon", label: "Mon" }}, {{ value: "tue", label: "Tue" }},
  {{ value: "wed", label: "Wed" }}, {{ value: "thu", label: "Thu" }},
  {{ value: "fri", label: "Fri" }}, {{ value: "sat", label: "Sat" }},
  {{ value: "sun", label: "Sun" }},
];
function ruleFields(zones) {{
  const zoneOpts = ["", ...zones];
  return [
    ["from", "From zone", zoneOpts],
    ["to", "To zone", zoneOpts],
    ["action", "Action", ["accept", "drop", "reject"]],
    ["#", "What it matches"],
    ["proto", "Protocol",
     ["", "tcp", "udp", "tcp_udp", "icmp", "icmpv6", "vrrp", "esp", "ah", "gre", "ospf", "pim"]],
    ["port", "Port"],
    ["port-group", "Port group"],
    // Both families' names, since which numbering applies follows from the
    // protocol above. A number is accepted too.
    ["icmp-type", "ICMP type", ["", "echo-request", "echo-reply",
      "destination-unreachable", "packet-too-big", "time-exceeded",
      "parameter-problem", "redirect", "router-solicitation",
      "router-advertisement", "neighbor-solicitation", "neighbor-advertisement"]],
    ["source", "Source"],
    ["source-group", "Source group"],
    ["destination", "Destination"],
    ["destination-group", "Destination group"],
    // Each of these names a *group*, not the thing itself: the appliance takes
    // `firewall group mac-group <name>` here and refuses a MAC, and the same
    // for the links — which is why neither is a set of tick boxes over this
    // box's interfaces however much the label sounds like one.
    ["source-mac-group", "Sender MAC group"],
    ["interface-group", "Only on these links"],
    // A rule with no address applies to both families; this is how it says
    // otherwise. `out` covers traffic this box originates, and is IPv4 only.
    ["family", "Address family", ["", "ipv4", "ipv6"]],
    ["direction", "Direction", ["", "in", "out"]],
    // The schedule is three leaves under one word, and `set … schedule days …`
    // is exactly the command the CLI takes. `pick` rather than `list`: the
    // appliance *assigns* the days, so the line that writes them must not be
    // preceded by a delete — see [`fieldLines`].
    ["#", "When it is open"],
    ["schedule days", "Open on days", RULE_DAYS, "pick"],
    ["schedule start", "Opens at"],
    ["schedule end", "Closes at"],
    ["#", "How much it lets through"],
    ["limit", "New flows"],
    ["burst", "Burst"],
    ["#", "What it is called, and whether it is on"],
    ["log", "Log matches", ["", "true", "false"]],
    ["disabled", "Disabled", ["", "true", "false"]],
    ["description", "Description"],
  ];
}}

// What a rule asks for depends on the protocol, because the appliance does. A
// port on a protocol that carries none is refused — "icmp carries no ports" —
// an ICMP type "needs protocol icmp or icmpv6", and a rate limit or a schedule
// "is only valid on a port rule". Offering all of it against every protocol is
// how a rule form asks for a rule nobody could commit.
const PORTED = ["tcp", "udp", "tcp_udp"];
const keyed = (now) => !!now.proto;
const RULE_ONLY = {{
  key: "proto",
  map: {{
    port: PORTED, "port-group": PORTED,
    "icmp-type": ["icmp", "icmpv6"],
    // A rule keyed by protocol, which is what `is_port_rule` means: a port on
    // TCP or UDP, or a protocol that carries no ports and is the match itself.
    // The port is beside these, so it is not asked for twice.
    limit: keyed, burst: keyed,
    "schedule days": keyed, "schedule start": keyed, "schedule end": keyed,
  }},
}};

// The editor folds like the add panel does, from the same `FORMS.rule` — one
// rule, one shape, whether it is being made or changed. It used to be the whole
// rule flat, twenty-four boxes under five headings, on the reasoning that an
// editor is opened deliberately and has nothing to reveal; but a rule that sets
// seven of its fields still read as a rule that sets twenty-four, and the fold
// is honest here for the same reason it is in the add panel — a field the rule
// actually carries stays on screen (see `fieldGrid`'s honesty rule), only the
// unset ones go behind "More settings". `openEditor` passes `FORMS.rule`
// directly so the essential set is shared, not copied.

// What the editor is currently editing: the fields it was built from, their
// widgets, and the rule as it was — the last of these is what makes an emptied
// field mean "remove this setting" rather than "leave it alone".
let editing = null;

function script() {{
  const name = $("r-name").value.trim();
  if (!name || !editing) return [];
  return fieldLines(editing.fields, editing.widgets, "firewall rule " + name, editing.before);
}}

// One rule, one shape. The dialog used to unpick the mask and re-lay its fields
// in a grid of its own, so the same rule was a four-column mask when it was
// being created and a single column of twenty rows when it was being edited —
// two forms for one object, and the operator learning both. It holds the mask
// now, exactly as the add panel does, and is wide enough to be one.
function openEditor(rule, zones) {{
  $("editortitle").textContent = rule ? "Edit rule " + rule.name : "New rule";
  $("r-name").value = rule ? rule.name : "";
  $("r-name").readOnly = !!rule;
  const fields = ruleFields(zones || []);
  fieldPath = "firewall rule " + (rule ? rule.name : "<new>");
  fieldSubject = "";
  const {{ grid, widgets, more, validate }} = fieldGrid(fields, rule, null, FORMS.rule);
  const box = $("editorfields");
  // Held before the box is emptied: after the second open the name field is a
  // child of the mask this is about to throw away, and emptying first would
  // detach it and leave `$("r-namefield")` answering null.
  const named = $("r-namefield");
  box.textContent = "";
  maskHost(box);
  // The name leads the mask rather than standing above it, which is where the
  // add panel puts it: two forms for one rule differing only in where its name
  // went is still two forms.
  grid.firstElementChild.prepend(named);
  box.append(grid);
  // The reveal control the fold hands back, placed beside the modal's own
  // buttons and cleared first so re-editing does not stack a second one.
  const moreHost = $("editormore");
  moreHost.textContent = "";
  if (more) moreHost.append(more);
  editing = {{ fields, widgets, before: rule, validate }};
  $("r-name").removeAttribute("aria-invalid");
  $("editorerr").textContent = "";
  $("editor").showModal();
}}

// Editing stages, it does not apply. The appliance's own model is a candidate
// configuration you commit or discard, and a console whose every button was a
// commit would be a different product from the CLI beside it. So a form's
// Apply appends its commands here, the header says how many are waiting, and
// nothing reaches the box until Apply — or Discard throws them away, which is
// what makes clicking safe enough not to need a confirmation on every delete.
// Each entry is what the operator did, plus the commands that will carry it
// out. The commands are the transport — they are how the appliance's own
// parser, validators and refusals guard a clicked change exactly as they guard
// a typed one — but they are not the interface. What the panel shows is the
// change, in words.
let staged = [];

function stage(label, lines) {{
  // A read-only account cannot apply, so it must not stage either: a change
  // it builds is a change it can only look at, and one it could not even
  // discard (Discard is gated with Apply). Refused here, once, where the
  // change was attempted — the buttons are gated too, but the lists rebuild
  // themselves after every fetch and a button can be drawn before the gate
  // runs over it, which is how a read-only account came to hold a pending
  // "delete firewall rule".
  const refusal = writeBlockReason();
  if (refusal) {{
    banner(refusal, "note");
    return;
  }}
  const cmds = lines.filter(Boolean);
  if (!cmds.length) return;
  staged.push({{ label, cmds }});
  renderStaged();
}}

function stagedCommands() {{
  return staged.flatMap((s) => s.cmds);
}}

// While an apply is out, the badge says so and nothing redraws it away —
// the apply path itself redraws the staged list halfway through.
// How many applies are running. An apply still reads the configuration again
// after it has shown its result, so two can overlap.
let applying = 0;

function renderStaged() {{
  const n = staged.length;
  if (applying) {{
    $("stagedbadge").textContent = "applying";
    $("stagedbadge").className = "pill busy";
  }} else {{
    $("stagedbadge").textContent = n ? n + " staged change" + (n === 1 ? "" : "s")
                                     : "no staged changes";
    $("stagedbadge").className = "pill" + (n ? " warn" : " rest");
  }}
  $("stagedbadge").title = n ? "Review the staged changes" : "";
  // The dock only exists while there is something to apply or discard — a
  // resting console must not offer actions that would do nothing. The page
  // makes room for it, so the last control of a long form can still be
  // scrolled clear of it.
  $("stagedcard").classList.toggle("hidden", n === 0);
  $("app").toggleAttribute("data-staged", n > 0);
  $("stagedtitle").textContent = n + " staged change" + (n === 1 ? "" : "s");
  // What was staged last, in the operator's own words: the answer to "did
  // that button do anything?" without opening the review.
  $("stagedlatest").textContent = n
    ? "Last: " + staged[n - 1].label + " — nothing reaches the appliance until you apply."
    : "Nothing reaches the appliance until you apply.";
  if (!n) {{
    stagedOpen = false;
    // The masks are keyed by the protected lines themselves; an empty batch
    // has no use for them, and sign-out empties the batch.
    reviewMasks.clear();
  }}
  $("stagedreview").setAttribute("aria-expanded", String(stagedOpen));
  $("stagedreview").textContent = stagedOpen ? "Hide review" : "Review";

  const list = $("stagedlist");
  list.classList.toggle("hidden", !stagedOpen || n === 0);
  list.textContent = "";
  staged.forEach((entry, i) => {{
    // A change is its label and the commands behind it. The commands are what
    // the appliance will be sent, so the review shows them — except a secret,
    // which is masked here exactly as its own field masks it.
    const cmds = el("pre", {{ class: "cmds", text: entry.cmds.map(reviewLine).join("\n") }});
    list.append(el("div", {{ class: "change" }}, [
      el("span", {{ class: "dot warn" }}),
      el("div", {{ class: "what" }}, [
        el("span", {{ class: "lbl", text: entry.label }}),
        cmds,
      ]),
      el("button", {{
        class: "btn", text: "Remove",
        "aria-label": "Remove staged change: " + entry.label,
        onclick: () => {{ staged.splice(i, 1); renderStaged(); }},
      }}),
    ]));
  }});
}}

// Whether the review is open. Kept out of the batch: opening it changes nothing.
let stagedOpen = false;

// One staged command as the review prints it. The batch can carry credentials
// — a pre-shared key, a peer identity, a password hash — and a review that
// printed them would put a secret on a shared screen that its own field keeps
// masked. The setting's name stays, so the operator still sees *that* it
// changes; the value does not.
//
// Two owners, on purpose. `fieldLines` knows a field is protected from the same
// classification that masks its input, and records the line it wrote. The word
// check behind it covers a bespoke control that stages a credential without
// going through a field table.
const reviewMasks = new Map();
function reviewLine(cmd) {{
  const masked = reviewMasks.get(cmd);
  if (masked) return masked;
  const words = String(cmd).split(" ");
  // A list is shortened by naming the entry to delete, so that shows it too.
  if (!["set", "delete"].includes(words[0]) || words.length < 3) return cmd;
  const at = words.findIndex((w, i) => i > 0 && i < words.length - 1
    && isSecretSetting(words.slice(1, i).join(" "), w));
  return at < 0 ? cmd : words.slice(0, at + 1).join(" ") + " ••••••";
}}

// `tail` is what turns a script into an intention: nothing commits, `commit`
// applies for this boot, `commit save` also persists.
async function applyStaged(tail) {{
  // Only `show` is proxied to a peer; `configure` always runs here. Applying
  // while a peer's configuration is on screen would change the wrong firewall
  // — and on a config-synced pair the object names match by construction, so
  // it would succeed.
  if (target) {{
    banner("You are looking at " + target + ". Changes are only ever applied to " +
           "this appliance, so nothing was sent — select this appliance first.", "note");
    return;
  }}
  if (!staged.length) {{
    // Typing in a mask and pressing Apply is the commonest way to lose an edit:
    // nothing was staged, so nothing happened, and nothing said so.
    banner(dirty.size
      ? "Nothing is applied yet — you have changes that are not staged. Press " +
        "Stage in the section you edited, then Apply."
      : "Nothing is staged. Edits are staged per section first: change a " +
        "setting, press Stage there, then Apply here.", "note");
    return;
  }}
  banner("");
  // Say that it is happening. An apply takes a second or two on the box and
  // longer on a slow link, and a button that goes quiet for that long reads
  // as a button that did nothing — which is when somebody presses it again.
  const working = busy(["applystaged", "validate"], "Applying…");
  try {{
    await applyStagedNow(tail);
  }} finally {{
    working();
  }}
}}

/// Mark buttons as working until the returned function is called: disabled,
/// a spinner, and the verb in the present tense. The first apply notes the
/// text, the last one to end puts it back: one that started in between would
/// note "Applying…" and leave the button locked. `renderWho` decides what the
/// account may press.
const restingText = new Map();
function busy(ids, label) {{
  for (const id of ids) {{
    const b = $(id);
    if (!b) continue;
    if (!applying) restingText.set(b, b.textContent);
    b.disabled = true;
    b.classList.add("busy");
    if (label && id !== "validate") b.textContent = label;
  }}
  applying++;
  renderStaged();
  return () => {{
    applying--;
    if (applying) return;
    for (const [b, text] of restingText) {{
      b.classList.remove("busy");
      b.textContent = text;
    }}
    renderWho();
    renderStaged();
  }};
}}

async function applyStagedNow(tail) {{
  // Submit once. The management endpoint validates the complete candidate
  // before any write; HTTP 400 preserves the entire batch. Validate has no
  // commit and must also leave the staged list intact.
  const committed = tail.includes("commit");
  // Attribute a numbered refusal to the immutable submitted batch, not a
  // draft the operator changed while the request was in flight.
  const batch = staged.map((entry) => ({{ label: entry.label, cmds: entry.cmds.slice() }}));
  const sent = batch.flatMap((entry) => entry.cmds);
  let r;
  try {{
    r = await configure(sent.concat(tail));
  }} catch (e) {{
    // An apply that never reached the appliance has to say so. Left to throw,
    // the page swallowed it: no dialog, no banner, the changes still staged —
    // an operator pressing Apply and being answered with nothing at all.
    if (committed) await refreshTransaction();
    showResult({{ ok: false, uncertain: committed && !e.status,
      output: "error: " + (e.message || e) + (committed && !e.status
        ? " The request may have started. Check the pending revision after reconnecting; recovery runs independently." : "") }}, committed, refusedChange(e, batch), sent);
    return;
  }}
  const refused = !r.ok || summarise(r.output).some((n) => n.kind === "bad");
  showResult(r, committed, refused ? await culprit() : null, sent);
  // Only clear once they have actually run. A refused commit leaves the
  // commands staged, so the operator can fix one and try again rather than
  // reconstructing what they had clicked.
  if (committed && !refused) {{
    rememberPendingBatch(r.pending, staged);
    staged = [];
    renderStaged();
  }}
  await buildSearchIndex();
  await refresh();
}}

// The API numbers physical request lines. Unnumbered candidate errors,
// permission/transport failures and trailing commit/save never justify blame.
// This path must not replay configuration requests to identify a refusal.
function refusedChange(error, batch) {{
  if (error.status !== 400) return null;
  const match = /^line ([1-9][0-9]*) refused:/.exec(error.message || "");
  if (!match) return null;
  let line = Number(match[1]);
  if (!Number.isSafeInteger(line)) return null;
  for (const entry of batch) {{
    const count = entry.cmds.reduce((sum, command) => sum + command.split("\n").length, 0);
    if (line <= count) return entry.label;
    line -= count;
  }}
  return null;
}}

// Which staged change the appliance refused.
//
// The reply says what was wrong and never which line said it, and "That
// setting is not one this appliance accepts" is an unanswerable sentence when
// six changes are waiting: the operator cannot tell which one to correct, so
// the batch stays broken and nothing they do afterwards can be applied either.
//
// So the batch is replayed a change at a time — same lines, same order, no
// `commit`, so nothing is applied — and the first prefix that draws a refusal
// names the change that carries it. Only ever after a refusal, and only while
// the list is short enough for that to be quick: this is a hint that costs a
// few seconds in the one case where an operator is stuck, not something every
// apply pays for.
async function culprit() {{
  if (staged.length < 2 || staged.length > 12) return null;
  const sofar = [];
  for (const entry of staged) {{
    sofar.push(...entry.cmds);
    let r;
    try {{
      r = await configure(sofar);
    }} catch (e) {{
      return null;   // a hint is never worth losing the answer over
    }}
    if (!r.ok || summarise(r.output).some((n) => n.kind === "bad")) return entry.label;
  }}
  // The lines that survived were committed and saved, so a replay can come back
  // clean — better to say nothing than to blame the wrong change.
  return null;
}}

// What came back, as an outcome — never as a transcript.
//
// The appliance answers in its own voice, and that voice is a terminal's: a
// refusal is followed by the whole `set` grammar, which is exactly right at a
// prompt and exactly wrong in a console. So the reply is read for the lines
// that say something about *this* change — the errors, the warnings, and the
// confirmation — and the grammar dump is dropped. A console that pasted it
// would be handing an operator a manual page instead of an answer.
function summarise(output) {{
  const notes = [];
  let grammar = false;
  for (const raw of (output || "").split("\n")) {{
    const line = raw.trim();
    if (!line) continue;
    // The help dump is a run of `set …` lines under an "unknown set path"
    // error; the error itself is kept, its enclosed grammar is not.
    if (grammar) {{
      if (line.startsWith("set ") || line.startsWith("(") || line.startsWith("|")) continue;
      grammar = false;
    }}
    if (line.startsWith("error:")) {{
      const short = line.replace(/^error:\s*/, "");
      if (short.startsWith("unknown set path")) {{
        grammar = true;
        notes.push({{ kind: "bad", text: "That setting is not one this appliance accepts." }});
        continue;
      }}
      notes.push({{ kind: "bad", text: short }});
      continue;
    }}
    if (line.startsWith("warning:")) {{
      notes.push({{ kind: "warn", text: line.replace(/^warning:\s*/, "") }});
      continue;
    }}
    if (line.startsWith("✔") || line.startsWith("commit:")) {{
      notes.push({{ kind: "ok", text: line.replace(/^✔\s*/, "") }});
    }}
  }}
  return notes;
}}

// The appliance's advisories, each said once.
//
// A commit warns about the whole configuration, one line per object, and most
// of those lines say the same thing about a different object: a policy written
// as zone pairs draws one paragraph per rule, at every apply, including the
// apply that only renamed the box. A wall like that is read once and never
// again, and the line about the rule just written is somewhere inside it. So
// lines that differ only in the object they name become one line naming them
// all, and a line that names something in this batch comes first. Nothing is
// dropped and nothing is reworded — the sentence is the appliance's, and the
// name it opened with becomes the row's heading.
//
// "In this batch" is read from the commands, not guessed from the words: an
// advisory about `rule "ssh"` belongs to a batch that says `… rule ssh …`,
// and not to one that merely sets `services ssh port`.
const ADVICE = /^([a-z][a-z0-9 -]*?) "([^"]+)": ([\s\S]+)$/;
function advisories(notes, sent) {{
  // Every adjacent pair of words the batch sent: "rule ssh", "ssh port", …
  const pairs = new Set((sent || []).flatMap((c) => {{
    const w = String(c).split(" ");
    return w.slice(1).map((word, i) => w[i] + " " + word);
  }}));
  const sentFor = (g, name) => pairs.has(g.kind.split(" ").pop() + " " + name);
  const groups = new Map();
  for (const n of notes) {{
    const m = ADVICE.exec(n.text);
    const kind = m ? m[1] : "";
    const text = m ? m[3] : n.text;
    const key = JSON.stringify([kind, text]);
    if (!groups.has(key)) groups.set(key, {{ kind, text, names: [] }});
    if (m && !groups.get(key).names.includes(m[2])) groups.get(key).names.push(m[2]);
  }}
  return [...groups.values()].map((g) => {{
    const mine = (name) => (sentFor(g, name) ? 0 : 1);
    const names = g.names.slice().sort((x, y) => mine(x) - mine(y));
    // "rule" for one and "rules" for several, where adding an s is English; a
    // kind that is already a path ("services dns") stays as it was written.
    const kind = names.length > 1 && /^[a-z]*[a-rt-xz]$/.test(g.kind) ? g.kind + "s" : g.kind;
    return {{
      subject: names.length ? kind.charAt(0).toUpperCase() + kind.slice(1) + " " + names.join(", ") : "",
      text: g.text,
      mine: names.some((name) => sentFor(g, name)),
    }};
  }}).sort((x, y) => (x.mine ? 0 : 1) - (y.mine ? 0 : 1));
}}

function showResult(r, committed, blamed, sent) {{
  $("result").dataset.transaction = r.pending?.id || "";
  const said = summarise(r.output);
  // An advisory is about the configuration, not about whether this went
  // through. The answer comes first and the advice follows it.
  const advice = advisories(said.filter((n) => n.kind === "warn"), sent);
  const notes = said.filter((n) => n.kind !== "warn");
  const failed = notes.some((n) => n.kind === "bad");
  // The appliance runs the commands it can and reports what it could not: a
  // batch that is refused *and* committed leaves the box changed, and calling
  // that "Not applied" sends an operator to re-run commands that already ran.
  const partly = failed && /commit ok/i.test(r.output || "");
  // Validating and applying are different answers to different questions, and
  // a dialog that says "Applied" after a validate is a lie an operator acts on.
  $("resulttitle").textContent = r.uncertain ? "Connection interrupted" : failed
    ? (committed ? (partly ? "Partly applied" : "Not applied") : "This would be refused")
    : (committed ? (r.pending ? (r.pending.ready ? "Awaiting confirmation" : "Applying configuration") : "Applied") : "This would be accepted");
  const box = $("resultout");
  box.textContent = "";
  if (!notes.length) {{
    notes.push({{
      kind: r.ok ? "ok" : "bad",
      text: r.ok
        ? (committed ? "Done." : "Checked, and nothing was changed — the changes are still staged.")
        : "The appliance refused this.",
    }});
  }}
  if (!committed && !failed) {{
    notes.push({{ kind: "ok", text: "Press Apply and save in the bar below when you are ready." }});
  }}
  if (partly) {{
    notes.unshift({{ kind: "warn", text:
      "Some of this was applied and saved before the refusal — the appliance " +
      "runs what it can. Check the section before applying again." }});
  }}
  // Which of the waiting changes it came from. First, because a refusal an
  // operator cannot place is one they cannot act on.
  if (blamed) {{
    notes.unshift({{ kind: "bad", text: "The refusal came from: " + blamed +
      " — remove or correct that change, the rest are still staged." }});
  }}
  for (const n of notes) {{
    box.append(el("div", {{ class: "change" }}, [
      el("span", {{ class: "dot " + (n.kind === "bad" ? "down" : n.kind === "warn" ? "warn" : "up") }}),
      el("span", {{ class: "what", text: n.text }}),
    ]));
  }}
  // A key or seed the appliance minted for this change (`generate`): the far
  // end needs it, and no later read shows a secret to an account, so this
  // dialog is the one time it appears. Only from the committing response.
  if (committed && Array.isArray(r.generated) && r.generated.length) {{
    box.append(el("div", {{ class: "change generated" }}, [
      el("span", {{ class: "dot warn" }}),
      el("div", {{ class: "what" }}, [
        el("span", {{ class: "lbl", text: "Copy this now — it is shown only once" }}),
        el("pre", {{ class: "cmds", text: r.generated.join("\n") }}),
      ]),
    ]));
  }}
  for (const a of advice) {{
    box.append(el("div", {{ class: "change advice" }}, [
      el("span", {{ class: "dot warn" }}),
      el("div", {{ class: "what" }}, [
        ...(a.subject ? [el("span", {{ class: "lbl", text: a.subject }})] : []),
        el("span", {{ text: a.text }}),
      ]),
    ]));
  }}
  $("result").showModal();
}}


// ---- objects, in one language --------------------------------------------

// Every configurable thing on this appliance is the same shape: a named object
// with a handful of fields. Rendering that once is what makes a zone, a tunnel
// and a DHCP server read alike — and it is why they cannot disagree about how a
// setting is written, since they all go through `path(name)`.
//
// `fields` is [key, label, options?]. An options list becomes a select, so a
// field with a fixed vocabulary is chosen rather than spelled.
// A setting the appliance may state more than once — a blocked country, a
// blocked source — arrives as one leaf per value. Keeping the last would show
// one of three and let an operator remove the other two without seeing them, so
// repeats are joined into the list they are.
function addLeaf(row, key, value) {{
  row[key] = row[key] === undefined ? value : row[key] + "," + value;
}}

function entriesUnder(leaves, prefix) {{
  const depth = prefix.length;
  const out = new Map();
  for (const l of leaves) {{
    if (l.path.length < depth + 2) continue;
    if (prefix.some((p, i) => l.path[i] !== p)) continue;
    const name = l.path[depth];
    if (!out.has(name)) out.set(name, withLines({{ name }}));
    addLeaf(out.get(name), l.path.slice(depth + 1).join(" "), l.value);
    out.get(name).lines.push([...l.path.slice(depth + 1), l.value].join(" "));
  }}
  return [...out.values()];
}}

// A row also keeps the lines it was read from. It is not enumerable, so that a
// loop over the settings of a row does not meet it.
function withLines(row) {{
  return Object.defineProperty(row, "lines", {{ value: [] }});
}}

// A setting whose name has more than one word — `rpki rtr`, `pim rp-address`,
// `offload gro` — is written by the appliance either as a block or on one line.
// Only the field table knows where such a name ends and its value begins, so
// every mask and every list reads its row through this.
function readFields(fields, row) {{
  if (!row || !row.lines) return row;
  const out = {{ ...row }};
  for (const key of new Set(fields.map((f) => f[0]))) {{
    if (!key.includes(" ") || out[key] !== undefined) continue;
    for (const line of row.lines) {{
      if (line.startsWith(key + " ")) addLeaf(out, key, line.slice(key.length + 1));
    }}
  }}
  return out;
}}

// Every leaf directly under one node, as a row the field grid can read.
function fieldsOf(leaves, node) {{
  const row = withLines({{}});
  const under = node + " ";
  for (const l of leaves) {{
    if (l.node === node) addLeaf(row, l.path[l.path.length - 1], l.value);
    const line = l.path.join(" ") + " " + l.value;
    if (line.startsWith(under)) row.lines.push(line.slice(under.length));
  }}
  // An entry with settings of its own is a block, and still one of the list.
  for (const list of BY_ENTRY) {{
    const field = list.slice(under.length);
    if (list !== under + field || field.includes(" ")) continue;
    const blocks = entriesUnder(leaves, list.split(" ")).map((one) => one.name);
    const names = new Set([...listOf(row[field]), ...blocks]);
    if (names.size) row[field] = [...names].join(",");
  }}
  return row;
}}


// ---- what a value means --------------------------------------------------
//
// A field is a box you type into; a hint is the console reading it back to you.
// Most of these are arithmetic the browser can do on its own — a prefix's range
// and size, a port's usual service, how many countries a list names — and they
// cost nothing and work on an isolated appliance.
//
// Two are questions only the world can answer, and for those the page asks
// *this appliance*, which asks the registry. The console still fetches nothing
// from outside itself; that is the whole reason it works on a dark network.

const WELL_KNOWN_PORTS = {{
  20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
  67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 110: "pop3", 123: "ntp",
  143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "smb",
  465: "smtps", 500: "isakmp", 514: "syslog", 587: "submission", 636: "ldaps",
  853: "dns-over-tls", 993: "imaps", 995: "pop3s", 1194: "openvpn",
  1701: "l2tp", 1723: "pptp", 1812: "radius", 3306: "mysql", 3389: "rdp",
  4500: "ipsec-nat-t", 5060: "sip", 5432: "postgres", 5900: "vnc",
  6379: "redis", 8080: "http-alt", 8443: "https-alt", 51820: "wireguard",
}};

function groupDigits(n) {{ return n.toLocaleString(); }}

// An IPv4 prefix, said as the range it actually covers. "10.0.0.0/8" is not a
// number of hosts anyone holds in their head.
function v4Range(text) {{
  const m = text.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m) return null;
  const octets = [1, 2, 3, 4].map((i) => Number(m[i]));
  const bits = Number(m[5]);
  if (octets.some((o) => o > 255) || bits > 32) return null;
  const base = ((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
  const size = Math.pow(2, 32 - bits);
  const mask = size - 1;
  const first = (base & ~mask) >>> 0;
  const last = (first + mask) >>> 0;
  const show = (n) => [24, 16, 8, 0].map((sh) => (n >>> sh) & 255).join(".");
  if (bits === 32) return show(first) + " · one address";
  const usable = bits <= 30 ? " · " + groupDigits(size - 2) + " usable" : "";
  return show(first) + " – " + show(last) + " · " + groupDigits(size) + " addresses" + usable;
}}

function cidrHint(value) {{
  const text = value.trim();
  if (!text) return "";
  if (text === "dhcp") return "address obtained from the upstream DHCP server";
  if (text === "auto") return "address formed from Router Advertisements (SLAAC)";
  const v4 = v4Range(text);
  if (v4) return v4;
  if (text.includes(":")) {{
    const bits = text.split("/")[1];
    return bits ? "IPv6, /" + bits + " — " + (Number(bits) === 64 ? "one subnet" : "a block of subnets")
                : "an IPv6 address";
  }}
  return "";
}}

// `host:port` read back, so the halves can be told apart at a glance. A v6
// endpoint carries colons of its own and is written `[fd00::1]:51820`, which is
// the one case a naive split gets wrong and then says something confident and
// untrue about.
function endpointHint(value) {{
  const text = value.trim();
  if (!text) return "";
  const bracketed = text.match(/^\[(.+)\]:(\d+)$/);
  const plain = bracketed ? null : text.match(/^([^:]+):(\d+)$/);
  const m = bracketed || plain;
  if (!m) {{
    return text.includes(":") && !bracketed
      ? "an IPv6 endpoint is written [address]:port"
      : "needs a port — host:port";
  }}
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return "the port is out of range";
  const named = WELL_KNOWN_PORTS[port] ? ", usually " + WELL_KNOWN_PORTS[port] : "";
  return m[1] + " on port " + port + named;
}}

function portHint(value) {{
  const text = value.trim();
  if (!text) return "";
  const range = text.match(/^(\d+)-(\d+)$/);
  if (range) {{
    const span = Number(range[2]) - Number(range[1]) + 1;
    return span > 0 ? groupDigits(span) + " ports" : "the range runs backwards";
  }}
  const n = Number(text);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return "";
  return WELL_KNOWN_PORTS[n] ? "usually " + WELL_KNOWN_PORTS[n] : "";
}}

/// What the box's own list has to say, for a setting the appliance validates
/// against a set the console cannot see.
///
/// A bare `<datalist>` shows nothing until somebody types, so an operator who
/// did not already know the answers is looking at a plain box. This says the
/// answers are there and how many, and once there is something in the box it
/// says whether the appliance would take it — at the keyboard rather than at
/// commit, on a box somebody is already logged into.
const choiceHint = (kind, noun) => (value) => {{
  const options = choiceCache[kind];
  if (!options || !options.length) return "";
  const text = value.trim();
  if (!text) {{
    return options.length + " " + noun + "s on this appliance — type to narrow the list";
  }}
  if (options.includes(text)) return "";
  const lower = text.toLowerCase();
  const near = options.filter((o) => o.toLowerCase().includes(lower)).slice(0, 3);
  return near.length ? "did you mean " + near.join(", ") + "?"
                     : "this appliance has no " + noun + " by that name";
}};

function countryHint(value) {{
  const codes = value.split(/[,\s]+/).filter(Boolean);
  if (!codes.length) return "";
  const wrong = codes.filter((c) => !/^[A-Za-z]{{2}}$/.test(c));
  if (wrong.length) return "not a country code: " + wrong.join(", ");
  return codes.length + (codes.length === 1 ? " country" : " countries") + " blocked entirely";
}}

// The two that need the world. The appliance answers, and answers "not known"
// rather than failing when it has no route out.
async function ask(kind, value) {{
  try {{
    const r = await (await api("/api/v1/lookup/" + kind + "/" + encodeURIComponent(value))).json();
    return r.known ? r.answer : "";
  }} catch (e) {{ return ""; }}
}}

function asnHint(value) {{
  const text = value.trim();
  if (!/^\d+$/.test(text)) return "";
  const n = Number(text);
  if (n > 4294967295) return "beyond the largest AS number";
  // Typing the number is the one thing in this console an operator cannot check
  // against anything on the page: 65010 and 65001 look alike, and the wrong one
  // is a session that never comes up.
  return ask("asn", text);
}}

function addressHint(value) {{
  const text = value.trim();
  const v4 = v4Range(text);
  if (v4) return v4;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(text) || text.includes(":")) return ask("ptr", text);
  return "";
}}

// A lifetime in days is a date somebody will be woken up by. Saying which one
// turns "3650" into a decision rather than a number.
function validityHint(value) {{
  const days = Number((value || "").trim());
  if (!Number.isInteger(days) || days <= 0) return "";
  const when = new Date(Date.now() + days * 86400000);
  const years = days / 365;
  const rough = years >= 1.5 ? " (~" + Math.round(years) + " years)"
              : years >= 0.8 ? " (~a year)" : "";
  return "expires " + when.toISOString().slice(0, 10) + rough;
}}

function mtuHint(value, values) {{
  const text = (value || "").trim();
  // Nothing typed: say what it will be, and where that comes from. For a bond
  // or a bridge that is its members — which is the answer an operator was
  // about to go and look up.
  if (!text) {{
    const members = ((values && values.member) || "").split(/[,\s]+/).filter(Boolean);
    if (members.length) {{
      const sizes = members.map((m) => (fieldsOf(lastLeaves, "interface " + m) || {{}}).mtu);
      const named = sizes.filter(Boolean);
      if (named.length && named.every((v) => v === named[0])) {{
        return named[0] + " — the size " + members.join(", ") + " already use";
      }}
      if (!named.length) return "the members set no size, so the usual 1500 applies";
      return "the members disagree: " + members.map((m, i) => m + " " + (sizes[i] || "1500")).join(", ");
    }}
    if (values && values.type === "pppoe") return "1492 on a PPPoE link";
    return "";
  }}
  const mtu = Number(text);
  if (!Number.isInteger(mtu) || mtu <= 0) return "";
  if (mtu < 1280) return "below 1280 — IPv6 will not run on this link";
  if (mtu === 1492) return "the usual PPPoE size";
  if (mtu === 1500) return "the ordinary Ethernet size";
  if (mtu >= 9000) return "jumbo frames — every device on the segment must agree";
  if (mtu < 1500) return "smaller than Ethernet's 1500 — for a tunnel's overhead";
  return "";
}}

// Which fields say something about themselves. Keyed by the setting's own name,
// so a field means the same thing wherever it appears.
const HINTS = {{
  "remote-as": asnHint, "local-as": asnHint, "as": asnHint,
  address: cidrHint, address6: cidrHint, source: cidrHint, destination: cidrHint,
  prefix: cidrHint, "local-subnet": cidrHint, "remote-subnet": cidrHint,
  "allowed-ips": cidrHint, pool: cidrHint, block: cidrHint,
  via: addressHint, gateway: addressHint, vip: addressHint,
  "virtual-address": addressHint, remote: addressHint, local: addressHint,
  check: addressHint, relay: addressHint,
  port: portHint, "listen-port": portHint, endpoint: endpointHint,
  "geoip-block": countryHint,
  timezone: choiceHint("timezone", "zone"),
  keyboard: choiceHint("keyboard", "keymap"),
  locale: choiceHint("locale", "locale"),
  "validity-days": validityHint, mtu: mtuHint, mru: mtuHint,
}};

// One hint per field, recomputed as it is typed into. Debounced because the
// asynchronous ones cross the network, and a keystroke is not a question.
function wireHint(field, widget, box, values, quiet) {{
  if (isUpdateSigningKey(field[0])) {{
    box.textContent = "Paste an Ed25519 PUBLIC KEY PEM or use file:/etc/sentinel/release.pem; never paste a private key.";
    return () => {{}};
  }}
  const compute = HINTS[field[0]];
  // What the appliance does with an empty box, where that is a sentence rather
  // than a value. It stands under the field, not in it: a placeholder is as
  // wide as its box and a sentence in one is a sentence with its end cut off.
  // Only while the box is empty — once there is a value, what the default was
  // is no longer what happens. Not under a dropdown: its unset entry says the
  // same thing already, and twice is once too often.
  const gloss = widget.tagName === "SELECT" ? "" : defaultGloss(field[0]);
  // What the field is for, when nothing more specific can be said about its
  // value: a box with a label and no other word is a box an operator has to
  // look up. Captured now — `fieldPath` belongs to whichever mask is being
  // built, and another one is built before this field is ever typed into. A
  // cell of a matrix stays quiet: its row and column are its explanation, and
  // sixteen sentences in a table is the questionnaire the table replaced.
  const help = quiet || echoesLabel(fieldHelp(field[0]), field[1]) ? "" : fieldHelp(field[0]);
  if (!compute && !gloss && !help) return () => {{}};
  let timer = null;
  const run = () => {{
    const value = widget.value || "";
    // Empty: what happens if it is left empty, else what it is. Filled: what it
    // is, unless there is something to say about the value itself.
    const idle = value ? help : (gloss || help);
    // Hints can wrap just like errors. Native change/async completion during
    // pointer-down must not move the pressed Add/Stage before pointer-up.
    // Reuse the shared validation feedback queue, including its cancel path.
    const paint = (text) => {{
      const update = () => {{
        if ((widget.value || "") !== value) return;
        box.textContent = text;
        // Prose reads as prose; a computed range or a default keeps the
        // technical face it has always had.
        box.classList.toggle("help", !!help && text === help);
      }};
      if (validationPointers.size) deferredBlurChecks.add(() => {{ if (widget.isConnected) update(); }});
      else update();
    }};
    if (!compute) {{ paint(idle); return; }}
    let answer;
    try {{ answer = compute(value, values ? values() : {{}}); }} catch (e) {{ answer = ""; }}
    if (answer && typeof answer.then === "function") {{
      // While the appliance is being asked about a value the slot is empty, as
      // it always was: the answer is what belongs there, and a line that is
      // about to be replaced reads as the answer to whoever is waiting for it.
      paint(value ? "" : idle);
      answer.then((text) => paint(text || idle));
      return;
    }}
    paint(answer || idle);
  }};
  widget.addEventListener("input", () => {{
    clearTimeout(timer);
    timer = setTimeout(run, 300);
  }});
  widget.addEventListener("change", run);
  run();
  // Handed back so a hint whose answer arrives after the render can be redrawn
  // without dispatching an event at the widget: an event would reach the mask's
  // own listener too, and the mask would mark itself changed by somebody.
  return run;
}}

// What already exists, for the fields that point at it.
//
// An operator adding an interface to a bond should be choosing from the
// interfaces this appliance has, not typing a name and finding out at commit
// time that they misremembered it. The vocabulary is read from the same
// configuration every mask is built from.
// The same entries a view would list, plus the ones that exist only as a staged
// change. A name typed into a picker is a thing that exists as far as the
// operator is concerned; a rule editor that will not open until the container
// has been *applied* makes "name a map, then give it a rule" two visits and one
// commit, and says nothing about why the button is dead in between.
function entriesWithStaged(rows, prefix) {{
  const out = rows.slice();
  const have = new Set(out.map((r) => r.name));
  const head = "set " + prefix.join(" ") + " ";
  for (const entry of staged) {{
    for (const command of entry.cmds) {{
      if (!command.startsWith(head)) continue;
      const name = command.slice(head.length).split(/\s+/)[0];
      if (name && !have.has(name)) {{ have.add(name); out.push({{ name }}); }}
    }}
  }}
  return out;
}}

function namesUnder(prefix) {{
  const names = entriesUnder(lastLeaves, prefix).map((r) => r.name);
  // What is staged counts too. In this console a change exists as soon as it is
  // staged, and refusing to offer a group somebody has just created — because
  // it is not committed yet — would mean creating a group and an account could
  // never be one piece of work.
  const head = "set " + prefix.join(" ") + " ";
  for (const entry of staged) {{
    for (const command of entry.cmds) {{
      if (!command.startsWith(head)) continue;
      const name = command.slice(head.length).split(/\s+/)[0];
      if (name && !names.includes(name)) names.push(name);
    }}
  }}
  return names;
}}

const VOCAB = {{
  zone: () => zoneNames(lastLeaves),
  parent: () => namesUnder(["interface"]),
  member: () => namesUnder(["interface"]),
  interface: () => namesUnder(["interface"]),
  "track-interface": () => namesUnder(["interface"]),
  "address-interface": () => namesUnder(["interface"]),
  // The link the translated traffic leaves by.
  "nat64 interface": () => namesUnder(["interface"]),
  // The session's source is one of this appliance's own addresses. Typing it is
  // how a neighbour ends up sourced from an address the peer does not expect.
  "update-source": () => localAddresses(),
  // `acme` is not a certificate somebody named; it is the appliance's own, and
  // the grammar offers it wherever a certificate is asked for.
  certificate: () => [...namesUnder(["pki", "certificate"]), "acme"],
  ca: () => namesUnder(["pki", "ca"]),
  group: () => namesUnder(["system", "group"]),
  "match prefix-list": () => namesUnder(["policy", "prefix-list"]),
  import: () => namesUnder(["policy", "route-map"]),
  export: () => namesUnder(["policy", "route-map"]),
  "prefix-list": () => namesUnder(["policy", "prefix-list"]),
  "source-group": () => namesUnder(["firewall", "group", "address-group"]),
  "destination-group": () => namesUnder(["firewall", "group", "address-group"]),
  "port-group": () => namesUnder(["firewall", "group", "port-group"]),
  "interface-group": () => namesUnder(["firewall", "group", "interface-group"]),
  "source-mac-group": () => namesUnder(["firewall", "group", "mac-group"]),
  "default-group": () => namesUnder(["system", "group"]),
  // Every remaining setting whose value has to be the name of a link this
  // appliance has. A key that carries its path — `bond primary`, `pim
  // interface` — is spelled out, because the first word of those is the block
  // they sit in and says nothing about what may go in the box.
  dev: () => namesUnder(["interface"]),
  "bond primary": () => namesUnder(["interface"]),
  "mirror-ingress": () => namesUnder(["interface"]),
  "mirror-egress": () => namesUnder(["interface"]),
  "pd-from": () => namesUnder(["interface"]),
  "serve-on": () => namesUnder(["interface"]),
  "passive-interface": () => namesUnder(["interface"]),
  "underlay-interface": () => namesUnder(["interface"]),
  "additional-underlay-interface": () => namesUnder(["interface"]),
  "pim interface": () => namesUnder(["interface"]),
  vti: () => namesUnder(["interface"]),
  vrf: () => namesUnder(["protocols", "vrf"]),
  "wan-zone": () => zoneNames(lastLeaves),
  // The uplinks multi-WAN knows, so a policy points at one that exists rather
  // than at an interface name that was never made an uplink.
  uplink: () => namesUnder(["multiwan", "uplink"]),
}};

// Where a setting's name means something else than it does everywhere else.
// `import` is a route map under a BGP neighbour and under `protocols`; under a
// VRF the same word takes a route target — `65001:100` — and offering the box's
// route maps there was a picker whose every answer the appliance refuses.
// Longest matching path wins, and `null` means the field is free text after all.
const PATH_VOCAB = {{
  "protocols vrf": {{ import: null, export: null }},
  // A service rides on an SPBM B-VID and an SPBV address on an SPBV VID.
  "protocols spb service": {{ bvid: () => spbVids("spbm") }},
  "protocols spb spbv-mac": {{ vid: () => spbVids("spbv") }},
  // The members of a witness are the pair's addresses, not links of this box.
  "system ha-witness": {{ member: null }},
  // And the other way about: a word too general to answer anywhere becomes an
  // answerable one here. A user group holds the remote-access accounts this
  // box has; `user` elsewhere is a login on somebody else's SMTP relay.
  "firewall group user-group": {{
    user: () => namesUnder(["vpn", "openconnect", "user"]),
  }},
}};
function vocabularyFor(key) {{
  let best = null;
  for (const prefix of Object.keys(PATH_VOCAB)) {{
    if (!fieldPath.startsWith(prefix)) continue;
    if (!(key in PATH_VOCAB[prefix])) continue;
    if (best === null || prefix.length >= best.length) best = prefix;
  }}
  if (best !== null) return PATH_VOCAB[best][key];
  return VOCAB[key] || VOCAB[String(key).split(" ")[0]] || null;
}}

// Every address this appliance carries, from the configuration rather than from
// the live link: what a session may be sourced from is what the box is
// configured to hold, and an address that has not come up yet is still the
// right answer.
function localAddresses() {{
  const out = [];
  for (const l of lastLeaves) {{
    if (l.path[0] !== "interface") continue;
    const leaf = l.path[l.path.length - 1];
    if (leaf !== "address" && leaf !== "address6") continue;
    for (const one of String(l.value).split(/[,\s]+/)) {{
      const bare = one.split("/")[0].trim();
      if (bare && bare !== "dhcp" && !out.includes(bare)) out.push(bare);
    }}
  }}
  return out;
}}

/// A box of choices with a value, so the rest of the form can treat it as an
/// ordinary widget: `.value` is the comma-separated selection, which is exactly
/// what a repeatable setting is written from.
/// `unknown` is what is written behind an entry the options do not have.
function multiPick(options, current, unknown = "") {{
  const box = el("div", {{ class: "pick" }});
  const chosen = new Set((current || "").split(/[,\s]+/).filter(Boolean));
  const boxes = [];
  // An entry this list does not know is offered as well, each one by itself:
  // a box that is missing here would be a value lost with the next change.
  const known = new Set(options.map(optValue));
  const all = [...[...chosen].filter((one) => !known.has(one))
    .map((value) => ({{ value, label: value + unknown }})), ...options];
  for (const option of all) {{
    // A tick box may be labelled with something other than what it writes: the
    // days a rule is open are `mon`…`sun` to the appliance and Mon…Sun to
    // anybody reading them.
    const value = optValue(option);
    const tick = el("input", {{ type: "checkbox", value }});
    tick.checked = chosen.has(value);
    tick.onchange = () => box.dispatchEvent(new Event("change"));
    boxes.push(tick);
    box.append(el("label", {{ class: "pickone" }}, [tick, el("span", {{ text: optLabel(option) }})]));
  }}
  if (!all.length) {{
    box.append(el("span", {{ class: "sub", text: "nothing to choose from yet" }}));
  }}
  Object.defineProperty(box, "value", {{
    // With the same boxes ticked as at the start this is what was read, letter
    // for letter. What stays ticked keeps its order and what is new comes last:
    // the uplinks of a multi-WAN policy are listed best first.
    get: () => {{
      const now = boxes.filter((b) => b.checked).map((b) => b.value);
      const kept = [...chosen].filter((one) => now.includes(one));
      if (kept.length === chosen.size && now.length === kept.length) return current || "";
      return [...kept, ...now.filter((one) => !chosen.has(one))].join(",");
    }},
    set: (v) => {{
      const want = new Set(String(v || "").split(/[,\s]+/).filter(Boolean));
      for (const b of boxes) b.checked = want.has(b.value);
    }},
  }});
  return box;
}}

// What the appliance uses when a field is left alone. Shown as the placeholder,
// so an empty box reads as "this is already right" rather than as one more
// thing to fill in — which is most of why a long form feels long.
const DEFAULTS = {{
  mtu: "1500",
  "pppoe mru": "1492",
  ttl: "0 — inherit from the inner packet",
  "vlan-protocol": "802.1q",
  "validity-days": "3650 for an authority, 825 for a certificate",
  "key-type": "ec",
  "listen-port": "51820",
  "macvlan-mode": "bridge",
  weight: "1",
  mode: "failover",
  // Everything below is read off the appliance's own source rather than
  // remembered from a vendor's documentation: a placeholder that names a
  // default an operator then cannot reproduce is worse than an empty box.
  "hold-time": "180",             // config.rs: proposed in OPEN
  "bond-mode": "active-backup",   // net.rs
  "cache-size": "150",            // dnsmasq's own
  "cgnat-base-port": "32768",     // DEFAULT_CGNAT_BASE_PORT
  "block-duration": "3600",       // DEFAULT_IDS_BLOCK_SECONDS
  "block-severity": "1",          // DEFAULT_IDS_BLOCK_SEVERITY
  "ike-proposal": "aes256-sha256-modp2048",   // DEFAULT_IKE_PROPOSAL
  "esp-proposal": "aes256-sha256-modp2048",   // DEFAULT_ESP_PROPOSAL
  "ike-version": "2",             // ipsec.rs
  "start-action": "start",        // DEFAULT_IPSEC_START_ACTION
  // Named rather than spelled out: the page may not carry an absolute URL, and
  // the directory it stands for is DEFAULT_ACME_DIRECTORY.
  "directory-url": "Let's Encrypt production",
  "ao-key-id": "100",             // config.rs: SendID/RecvID
  "bfd-auth-key-id": "1",
  "min-tx": "300", "min-rx": "300", "detect-mult": "3",
  "echo-interval": "100",
  "multihop min-tx": "1000", "multihop min-rx": "1000", "multihop detect-mult": "3",
  "check interval": "5", "check timeout": "2",
  "check fail": "3", "check rise": "3",
  "pd-subnet": "0",
  "user-attribute": "uid",        // api.rs
  "ip-type": "ipv4v6",            // wwan.rs
  "wireless band": "g",           // wireless.rs
  "wireless wpa mode": "wpa2",    // wireless.rs
  "dhcp6-pool lease-time": "12h",  // DHCP6_DEFAULT_LEASE
  dnssec: "no",                   // net.rs
  provider: "dyndns2",            // net.rs
  challenge: "http-01",           // acme.rs
  // Not constants, but still what happens when the box is left empty — and
  // that is the question a placeholder answers.
  "cluster-id": "the router id",
  "default-router": "the server's own address",   // net.rs: option 3 unset
  "commit-revisions": "50",                       // archive.rs: ARCHIVE_KEEP
}};

// Defaults that are only true in one place. `priority` means four different
// things in this console — a VRRP election, an IS-IS router priority, an
// uplink's order, a routing rule's slot — and one number in the placeholder
// beside all four was true beside one of them. Longest matching path wins.
const PATH_DEFAULTS = {{
  "protocols vrrp": {{ priority: "100", "advert-interval": "1000" }},
  "protocols ospf": {{
    "hello-interval": "10", "dead-interval": "40",
    "graceful-restart-period": "120", "redistribute-metric": "20",
  }},
  "protocols ospf3": {{ "instance-id": "0", "redistribute-metric": "20" }},
  "protocols bfd": {{ "auth-key-id": "1" }},
  // Wren's own: it decides when these are not set.
  "protocols bgp": {{ "fast-external-failover": "on" }},
  "protocols babel": {{
    "max-neighbors": "1024", "max-routes": "400000", "max-routes-per-neighbor": "100000",
  }},
  // spb.rs: DEFAULT_*; a port's metric and an ECT index are 802.1aq's own,
  // and the data plane's table sizes the agent's.
  // `mode` has none — a VID is SPBM or SPBV because somebody said which — and
  // naming the empty one here keeps the multi-WAN default off the box.
  "protocols spb": {{
    "bridge-priority": "32768", "hello-interval": "10", "hello-multiplier": "3",
    "max-lsps": "4096", area: "00", "mt-id": "0", metric: "10", ect: "1",
    "unicast-entries": "16384", "multicast-entries": "16384", "learned-macs": "8192",
    transmit: "true", receive: "true", mode: "",
    "sp-source-id": "the low 20 bits of the system id",
    "mcid-name": "IEEE802.1 SPB Default", "mcid-revision": "0", "mcid-check": "strict",
    "digest-convention": "loop-free-both", "spvid-pool": "3600-3999 with an SPBV VID, else none",
    "system-id": "the first port's MAC",
  }},
  // A burst left alone is one second's worth of the limit, which is what
  // "a hundred a second" already means to the person who typed it.
  "firewall rule": {{ burst: "one second's worth of the limit" }},
  "services reverse-proxy": {{ port: "443", mode: "http" }},
  "services portal": {{ port: "8082", "session-timeout": "3600" }},
  "services syslog": {{ port: "514" }},
  "services ssh": {{ port: "22" }},
  "services flow-export": {{ interval: "30", domain: "1" }},
  "system conntrack-sync": {{ port: "5429", interval: "1" }},
  "system ha": {{ mode: "witness", enabled: "off", preempt: "off", node: "1", priority: "200 for member 1, 100 for member 2", "peer-timeout-ms": "1000", "startup-delay-ms": "3000" }},
  "system aaa radius": {{ port: "1812", timeout: "3" }},
  "system aaa ldap": {{
    timeout: "5", tls: "ldaps", port: "636 with ldaps, 389 otherwise",
  }},
  "vpn openconnect": {{ port: "443" }},
  "nat nat64": {{ prefix: "64:ff9b::/96 — the well-known NAT64 prefix" }},
  // Which one it is follows from the encapsulation above it, so the field says
  // both rather than naming the one that happens to be commoner.
  evpn: {{ "udp-port": "4789 with VXLAN, 6081 with Geneve" }},
  fabric: {{ "reassert-interval": "600" }},
  // The posture, from the Firewall struct's own serde defaults. A zone's is
  // not a constant at all — it is whatever the global posture says — and one
  // table saying "off by default" beside both is the console answering a
  // question it was not asked.
  "firewall global": {{
    "default-action": "drop", stateful: "on", "block-icmp": "off",
    log: "off", "fail-closed": "on", "source-validation": "disable",
  }},
  "firewall global conntrack": {{
    "tcp-syn": "30", "tcp-established": "86400", "tcp-closing": "30",
    udp: "30", "udp-stream": "180", icmp: "10",
  }},
  "firewall zone": {{
    "default-action": "the global posture", stateful: "the global posture",
    "block-icmp": "the global posture", log: "the global posture",
    "source-validation": "the global posture",
  }},
  "pki ca": {{ "validity-days": "3650" }},
  "pki certificate": {{ "validity-days": "825" }},
}};

// The path the mask being built writes into, so a default can be true of one
// place without being claimed everywhere. Set around a render, like
// `fieldSubject`.
let fieldPath = "";

/// What the appliance uses when this field is left alone, or "" where nothing
/// in the source names one. An honest blank, never the label again.
function defaultOf(key) {{
  // Longest match wins, and it has to: `protocols ospf` is a prefix of
  // `protocols ospf3`, so first-match order would hand OSPFv3 the numbers
  // written down for OSPFv2.
  let best = "";
  for (const prefix of Object.keys(PATH_DEFAULTS)) {{
    if (!fieldPath.startsWith(prefix)) continue;
    if (PATH_DEFAULTS[prefix][key] === undefined) continue;
    if (prefix.length >= best.length) best = prefix;
  }}
  if (best) return PATH_DEFAULTS[best][key];
  return DEFAULTS[key] || "";
}}

/// The part of a default that fits in the box, or "" where none of it does.
///
/// A default is sometimes a value and sometimes a sentence about one — a
/// tunnel's TTL is `0`, and what 0 *means* is that the inner packet's TTL is
/// inherited. A placeholder is as wide as its field, so a sentence in one is a
/// sentence with its end cut off: the TTL box read "defaults to 0 -", which
/// says nothing and looks like the appliance stopped mid-word. So the box
/// carries the value and [`defaultGloss`] hands the rest to the hint under it.
function defaultHead(key) {{
  const full = defaultOf(key);
  if (!full) return "";
  const cut = full.indexOf(" — ");
  const head = cut === -1 ? full : full.slice(0, cut);
  // A default with no value in it at all — "the global posture", "the router
  // id" — has no head, and a placeholder guessed out of one is worse than an
  // empty box.
  return head.includes(" ") ? "" : head;
}}

/// The whole of a default, for the hint, where the box could only carry part of
/// it. "" where the placeholder already says all there is to say.
function defaultGloss(key) {{
  const full = defaultOf(key);
  return full.includes(" ") ? defaultLabel(full) : "";
}}

// A shape, not a default: what a value of this kind looks like, for the few
// settings whose format is not guessable from the label. Taken from the
// grammar's own placeholders (`<asn:value>`, `<host:port>`, …) rather than
// invented, and shown as an example so it can never be read as a value.
const EXAMPLES = {{
  community: "65001:100", "large-community": "65001:100:200",
  "ext-community": "rt:65001:100",
  "set community": "65001:100", "set large-community": "65001:100:200",
  "set ext-community": "rt:65001:100",
  "set add-community": "65001:100", "set add-large-community": "65001:100:200",
  "set add-ext-community": "rt:65001:100",
  rd: "65001:100", "rt-import": "65001:100", "rt-export": "65001:100",
  // A VRF's import and export are route targets, not route maps — see
  // PATH_VOCAB, which is what stops the box offering the wrong thing.
  import: "65001:100", export: "65001:100",
  "system-id": "0100.1001.0001", area: "49.0001",
  "nssa-area": "0.0.0.1", "stub-area": "0.0.0.1",
  "totally-stubby-area": "0.0.0.1", "totally-nssa-area": "0.0.0.1",
  "nssa-default-area": "0.0.0.1",
  collector: "10.0.0.9:2055", "rpki rtr": "10.0.0.9:3323",
  endpoint: "203.0.113.9:51820", backends: "10.0.0.5:8080",
  "schedule start": "08:00", "schedule end": "18:00",
  "schedule days": "mon,tue,wed,thu,fri",
  "host-override": "printer.example.com 10.0.0.9",
  "txt-record": "_acme-challenge.example.com token",
  "subject-alt-name": "DNS:vpn.example.com",
  "geoip-block": "CN,RU", block: "198.51.100.0/24",
  "dhcp duid": "00:03:00:01:02:00:00:00:00:01",
  "dhcpv6 duid": "00:03:00:01:02:00:00:00:00:01",
  // The tzdb has four hundred names in it. A dropdown of four hundred is not a
  // control anybody can use — that wants a search box, which is more than this
  // pass — so it stays a field, with the shape of an answer in it.
  timezone: "Europe/Berlin",
  locale: "en_US.UTF-8", keyboard: "de", "console device": "ttyS0",
  // tc's own spelling, which the appliance validates as written. `interval`
  // only reaches this where no default claims it, which is the shaping mask.
  bandwidth: "100mbit", interval: "5ms", target: "5ms",
  "macsec-peer": "02:00:00:00:00:01", "hw-id": "02:00:00:00:00:01",
  "wireless country": "DE",
}};

// The same word, a different shape, depending on where it is being set. An
// OSPF area is `0.0.0.0` or a number; an IS-IS area is an NET address prefix
// like `49.0001`, and one example beside both was wrong beside one of them.
// Longest matching path wins, as with the defaults.
const PATH_EXAMPLES = {{
  "protocols ospf": {{ area: "0.0.0.0" }},
  "protocols ospf3": {{ area: "0.0.0.0" }},
  "protocols isis": {{ area: "49.0001" }},
  "protocols spb": {{ "system-id": "0200.5e00.0001", spvid: "101, or auto" }},
}};
function exampleOf(key) {{
  let best = "";
  for (const prefix of Object.keys(PATH_EXAMPLES)) {{
    if (!fieldPath.startsWith(prefix)) continue;
    if (PATH_EXAMPLES[prefix][key] === undefined) continue;
    if (prefix.length >= best.length) best = prefix;
  }}
  if (best) return PATH_EXAMPLES[best][key];
  return EXAMPLES[key] || "";
}}

// The whole numbers. A bounded integer is not free-form text: the appliance
// already knows what may go in it, so the box knows too — the range comes from
// the CLI grammar's own placeholder (`<1-65535>`, `<1-4094>`, `<68-9216>`, …),
// and where the grammar declares only "a number" no upper bound is invented.
// `unit` is what the figure is counted in, shown beside the box instead of
// inside the label: a unit belongs to the value, not to its name.
const NUM = {{
  // ports
  port: [1, 65535], "listen-port": [1, 65535], "source-port": [1, 65535],
  "destination-port": [1, 65535], "udp-port": [1, 65535],
  "cgnat-base-port": [1, 65535], "cgnat-block-size": [1, 65535],
  // AS numbers
  "local-as": [1, 4294967295], "remote-as": [1, 4294967295],
  "origin-as": [1, 4294967295], "confederation id": [1, 4294967295],
  // link sizes
  mtu: [68, 9216, "bytes"], "pppoe mru": [68, 9216, "bytes"],
  vlan: [1, 4094], "vlan-untagged": [1, 4094],
  ttl: [0, 255], "ebgp-multihop": [0, 255, "hops"], "ttl-security": [0, 255, "hops"],
  key: [0, 4294967295],
  ge: [0, 128], le: [0, 128], "match metric-ge": [0, 128],
  "match metric-le": [0, 128], "prefix-length": [0, 128],
  "pd-subnet": [0, 255],
  // times
  "hold-time": [0, 65535, "s"], "hello-interval": [1, null, "s"],
  "dead-interval": [1, null, "s"], "graceful-restart-period": [1, null, "s"],
  "pim hello-interval": [1, null, "s"], "query-interval": [1, null, "s"],
  "query-response-interval": [1, null, "s"], "max-lifetime": [0, null, "s"],
  "router-lifetime": [0, null, "s"], "negative-ttl": [0, null, "s"],
  "session-timeout": [0, null, "s"], "block-duration": [0, null, "s"],
  "rpki rtr-refresh": [1, null, "s"], "ip arp-cache-timeout": [1, null, "s"],
  "bridge ageing-time": [0, null, "s"], "bridge forward-delay": [0, null, "s"],
  "bridge hello-time": [1, null, "s"], "bridge max-age": [1, null, "s"],
  "check interval": [1, null, "s"], "check timeout": [1, null, "s"],
  "validity-days": [1, null, "days"],
  "min-tx": [1, null, "ms"], "min-rx": [1, null, "ms"],
  "multihop min-tx": [1, null, "ms"], "multihop min-rx": [1, null, "ms"],
  "echo-interval": [1, null, "ms"], "advert-interval": [1, null, "ms"],
  "bond mii-interval": [0, null, "ms"], "bond arp-interval": [0, null, "ms"],
  "check jitter": [0, null, "ms"], "check latency": [0, null, "ms"],
  "ethernet rx-usecs": [0, null, "µs"], "ethernet tx-usecs": [0, null, "µs"],
  // counts and weights
  cost: [0, 65535], rxcost: [1, 65534], metric: [0, null], "redistribute-metric": [0, null],
  "set metric": [0, null], "set add-metric": [0, null],
  "set preference": [0, null], distance: [1, 255],
  priority: [0, null], "router-priority": [0, 255],
  "bridge priority": [0, 65535], "bridge-port priority": [0, 63],
  "bridge-port cost": [1, null], weight: [1, null],
  "priority-decrement": [1, 254], vrid: [1, 255],
  "detect-mult": [1, 255], "multihop detect-mult": [1, 255], "auth-key-id": [0, 255],
  "bfd-min-ttl": [1, 255],
  "ao-key-id": [0, 255], "bfd-auth-key-id": [0, 255],
  "check fail": [1, null], "check rise": [1, null], "check probes": [1, null],
  "check loss": [0, 100, "%"], multipath: [1, null, "paths"],
  "max-neighbors": [1, 4294967295], "max-routes": [1, 4294967295],
  "max-routes-per-neighbor": [1, 4294967295],
  "max-prefix": [1, null, "prefixes"], "max-length": [0, 128],
  "stub-default-cost": [0, null], table: [0, 4294967295],
  "commit-revisions": [1, null], "cache-size": [0, null],
  "pool-size": [1, null], "pool-offset": [0, null],
  "bond min-links": [0, null], robustness: [1, 255],
  "ipv6 dad-transmits": [0, null], "instance-id": [0, 255],
  evi: [1, null], vni: [1, 16777215], "l3-vni": [1, 16777215],
  "dhcp default-route-distance": [1, 255],
  "ethernet rx-ring": [1, null], "ethernet tx-ring": [1, null],
  "ethernet speed": [10, null, "Mbit/s"], "console speed": [1200, null, "baud"],
  "wireless channel": [0, 196], "wireless max-stations": [1, null],
  "pim spt-threshold": [0, null, "kbit/s"],
  mss: [1, null, "bytes"], "block-severity": [1, 4],
  timeout: [1, null, "s"], limit: [1, null], burst: [1, null],
  // `interval` is milliseconds in one mask and seconds in two others, so it
  // gets the box and the range but no unit: a unit guessed is a unit wrong.
  interval: [1, null],
  keepalive: [1, null, "s"],
}};

// Where a setting that is a figure almost everywhere may be something else.
// A firewall rule's port is `443` or `8000-8100`, and a box that only takes
// digits makes the second one unsayable — which is the opposite of the point.
// Traffic shaping speaks tc's own language — `100mbit`, `5ms` — and those are
// not figures either, however much they look like one with a unit stuck on.
const RANGED = {{
  "firewall rule": ["port"],
  interface: ["interval"],
}};
function ranged(key) {{
  for (const prefix of Object.keys(RANGED)) {{
    if (fieldPath.startsWith(prefix) && RANGED[prefix].includes(key)) return true;
  }}
  return false;
}}

// And the other way round: a word that is text almost everywhere and a bounded
// figure in one place. `domain` is a DNS domain on a DHCP server and a 32-bit
// observation domain in the flow exporter, so the range belongs to the path.
const PATH_NUM = {{
  "services flow-export": {{ domain: [0, 4294967295] }},
  // A rule's rate limit is packets a second and its burst is packets; the same
  // two words under `interface … qos` are an fq_codel backlog, which is a
  // depth and not a rate. One unit beside both would be wrong beside one.
  "firewall rule": {{ limit: [1, null, "packets/s"], burst: [1, null, "packets"] }},
  // Ports per host and the port they start at: figures with a range the
  // appliance already bounds, and a unit that says which of the two is which.
  "nat source": {{ "cgnat-block-size": [1, 65535, "ports"] }},
  // A bridge's figures, from spb.rs. `vid` is 0 on an attachment (the whole
  // port, untagged); an SPBV address's must be one of the SPBV VIDs. The
  // SPSourceID and the SPVID are not here: `auto` is a value of both, which a
  // number box cannot hold (see PATH_OFFERS).
  "protocols spb": {{
    "bridge-priority": [0, 61440], "mt-id": [0, 4094], "mcid-revision": [0, 65535],
    "hello-interval": [1, 65535, "s"], "hello-multiplier": [2, 100],
    "max-lsps": [64, 32768, "LSPs"], "auth-key-id": [0, 65535],
    "unicast-entries": [1, 1048576], "multicast-entries": [1, 1048576],
    "learned-macs": [1, 262144],
    metric: [1, 16777214], "port-id": [1, 65535], ect: [1, 16],
    bvid: [1, 4094], vid: [0, 4094],
  }},
}};
function boundsOf(key) {{
  for (const prefix of Object.keys(PATH_NUM)) {{
    if (fieldPath.startsWith(prefix) && PATH_NUM[prefix][key]) return PATH_NUM[prefix][key];
  }}
  return NUM[key] || null;
}}

// Values the console can offer rather than make an operator produce. A MAC is
// generated here; a WireGuard key is the word `generate`, because the appliance
// already knows that verb and minting a private key in a browser would be the
// one place this console invented its own crypto.
// How wide a field is, in the size of what goes in it. A port is five figures
// and a VLAN id four; a box eighteen characters wide beside them says the
// console does not know what a port is. Uniform columns are how a mask stops
// reading as a set of related facts and starts reading as a form.
const NARROW = [
  "port", "vlan-id", "cost", "mtu", "metric", "weight", "priority", "ttl",
  "distance", "limit", "burst", "hello-interval", "dead-interval",
  "advert-interval", "listen-port", "pool-size", "validity-days", "key-bits",
  "seq", "table", "vrf", "asn", "local-as", "remote-as", "area",
  "vrid", "block-size", "cgnat-block-size", "timeout",
];
const WIDTH = {{}};
for (const k of NARROW) WIDTH[k] = "w-s";
// A figure with a known range needs room for the figure and no more.
for (const k of Object.keys(NUM)) WIDTH[k] = "w-s";
// And a value with two halves in it needs the run: a name and an address, a
// record and its content. In a column sized for a port they are typed into a
// box that shows a third of what is in it.
for (const k of ["host-override", "txt-record"]) WIDTH[k] = "w-l";

const SUGGEST = {{
  mac: () => {{
    // Locally administered, unicast: the range set aside for exactly this.
    const bytes = [0x02];
    for (let i = 0; i < 5; i++) bytes.push(Math.floor(Math.random() * 256));
    return bytes.map((b) => b.toString(16).padStart(2, "0")).join(":");
  }},
  "private-key": () => "generate",
  // The appliance mints this one too, and prints it — a pre-shared key has to
  // be carried to the far end, so it is deliberately not a secret this box
  // keeps to itself.
  "preshared-key": () => "generate",
  // A base32 secret the browser makes, so it is never carried anywhere it does
  // not have to be. The appliance validates it on commit either way.
  totp: () => {{
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const raw = new Uint8Array(20);
    crypto.getRandomValues(raw);
    return [...raw].map((b) => alphabet[b & 31]).join("");
  }},
}};

// Settings whose answer is usually one of a handful the appliance already knows
// — but not necessarily. A router id is normally one of this box's addresses and
// is legally any 32-bit value; a tunnel is normally sourced from an address
// configured here and may be sourced from one that is not yet. A picker would
// make the unusual answer unsayable, so these are offered rather than imposed:
// the box's own answers drop down, and anything else can still be typed.
// Named so one list can serve every field that offers the same thing: a
// `<datalist>` is addressed by id, and a fresh one per box would be sixty
// copies of the same six addresses.
/// The network an interface address sits in, which is what a firewall rule or a
/// BGP `network` statement is written with — an operator holds `10.0.0.1/24` in
/// their head and has to hand-carry it to `10.0.0.0/24` every time.
function networkOf(cidr) {{
  const [addr, bitsText] = String(cidr).split("/");
  const bits = Number(bitsText);
  if (!addr || !Number.isInteger(bits)) return "";
  if (addr.includes(":")) return v6Network(addr, bits);
  const octets = addr.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o > 255)) return "";
  if (bits < 0 || bits > 32) return "";
  const base = ((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
  const first = bits === 0 ? 0 : (base & ~((Math.pow(2, 32 - bits)) - 1)) >>> 0;
  return [24, 16, 8, 0].map((sh) => (first >>> sh) & 255).join(".") + "/" + bits;
}}

/// The same, for IPv6. Written out byte by byte rather than with a shortcut for
/// prefixes that fall on a group boundary: /56 does not, and a rule offering a
/// prefix that is nearly the right one is worse than offering none.
function v6Network(addr, bits) {{
  if (bits < 0 || bits > 128) return "";
  const [head, tail] = addr.split("::");
  const part = (s) => (s ? s.split(":").filter(Boolean) : []);
  const left = part(head), right = tail === undefined ? [] : part(tail);
  if (tail === undefined && left.length !== 8) return "";
  const groups = tail === undefined
    ? left
    : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{{1,4}}$/.test(g))) return "";
  const bytes = [];
  for (const g of groups) {{
    const n = parseInt(g, 16);
    bytes.push((n >> 8) & 255, n & 255);
  }}
  for (let i = 0; i < 16; i++) {{
    const keep = Math.min(8, Math.max(0, bits - i * 8));
    bytes[i] &= keep === 8 ? 255 : (0xff << (8 - keep)) & 255;
  }}
  const out = [];
  for (let i = 0; i < 16; i += 2) out.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  // Compressed the way anybody would write it: the longest run of zero groups
  // becomes `::`, since an uncompressed prefix in a picker is a prefix nobody
  // recognises as the one they configured.
  let bestAt = -1, bestRun = 0, at = -1, run = 0;
  out.forEach((g, i) => {{
    if (g === "0") {{ if (at === -1) at = i; run++; if (run > bestRun) {{ bestRun = run; bestAt = at; }} }}
    else {{ at = -1; run = 0; }}
  }});
  const text = bestRun > 1
    ? out.slice(0, bestAt).join(":") + "::" + out.slice(bestAt + bestRun).join(":")
    : out.join(":");
  return text + "/" + bits;
}}

/// Every prefix this appliance is configured to sit in, which is what a rule
/// about "the office network" or "the guest network" is actually written with.
function configuredSubnets() {{
  const out = [];
  for (const l of lastLeaves) {{
    if (l.path[0] !== "interface") continue;
    const leaf = l.path[l.path.length - 1];
    if (leaf !== "address" && leaf !== "address6") continue;
    for (const one of String(l.value).split(/[,\s]+/)) {{
      if (!one.includes("/")) continue;
      const net = networkOf(one.trim());
      if (net && !out.includes(net)) out.push(net);
    }}
  }}
  return out;
}}

/// The subnets, with `any` in front of them. A rule that matches everything is
/// the commonest rule there is, and `any` is the word the appliance takes for
/// it — leaving it to be remembered is how a rule ends up with a blank that
/// means the same thing and reads as an unfinished form.
const anySubnet = () => ["any", ...configuredSubnets()];

/// The addresses this appliance has promised to particular machines.
///
/// A port forward points at a host, and the hosts this box can honestly name
/// are its DHCP *reservations* — not its leases. A lease is by definition an
/// address that will be something else next week, and a port forward aimed at
/// one is a port forward that breaks quietly; the console offering it would be
/// recommending the mistake.
function reservedHosts() {{
  const byName = new Map();
  for (const l of lastLeaves) {{
    if (l.path[0] !== "interface" || l.path[2] !== "dhcp-server") continue;
    if (l.path[3] !== "static-mapping" || l.path[5] !== "ip") continue;
    byName.set(String(l.value), l.path[4]);
  }}
  return [...byName].map(([ip, name]) => ({{ value: ip, label: ip + " · " + name }}));
}}

/// The ports that have a name, as the name and the number together. Sorted by
/// number, because that is the order somebody scanning for "the low one" reads.
function wellKnownPorts() {{
  return Object.keys(WELL_KNOWN_PORTS)
    .map(Number)
    .sort((a, b) => a - b)
    .map((n) => ({{ value: String(n), label: n + " · " + WELL_KNOWN_PORTS[n] }}));
}}

// The communities this appliance takes by name. RFC 1997's three and no more:
// `blackhole` and `graceful-shutdown` are real communities with real meanings
// and this box does not know either word, so a chip offering one would be the
// console recommending a value its own validator refuses. Kept honest by
// `every_community_offered_is_one_the_appliance_takes`.
const WELL_KNOWN_COMMUNITIES = ["no-export", "no-advertise", "no-export-subconfed"];

const OFFERS = {{ address: localAddresses }};
const OFFERED = {{
  "router-id": "address",
  // Unset, it is the router id — which is itself usually one of these.
  "cluster-id": "address",
  "vtep-ip": "address",
  "srv6-source": "address",
  // The address a tunnel leaves by, and the one a service listens on.
  local: "address",
  listen: "address",
  "listen-address": "address",
}};

// The same idea, where what may be offered depends on which mask the field is
// in. A firewall rule's `port` may be `8000-8100`, so it is the one place the
// setting is text rather than a bounded figure — and the one place an operator
// is naming a *service* rather than counting. `to` is a zone on a rule and the
// machine a forward points at under `nat destination`, and a table keyed by
// name alone would offer this box's DHCP reservations in both. Longest prefix
// wins, as everywhere else that a path decides what a word means.
const PATH_OFFERS = {{
  // IKE endpoints are IPv4 in the appliance schema. Do not recommend an
  // IPv6 local address while retaining dual-stack offers for other protocols.
  "vpn ipsec": {{ local: () => localAddresses().filter((address) => !address.includes(":")) }},
  "firewall rule": {{
    port: wellKnownPorts,
    source: anySubnet, destination: anySubnet,
  }},
  "nat destination": {{ to: reservedHosts }},
  "protocols spb": {{ "sp-source-id": () => ["auto"], spvid: () => ["auto"] }},
}};
function offersFor(key) {{
  let best = null;
  for (const prefix of Object.keys(PATH_OFFERS)) {{
    if (!fieldPath.startsWith(prefix)) continue;
    if (!(key in PATH_OFFERS[prefix])) continue;
    if (best === null || prefix.length >= best.length) best = prefix;
  }}
  if (best === null) return null;
  const make = PATH_OFFERS[best][key];
  return make ? make() : null;
}}

// Lists whose usual answers are worth having beside the box, added to what is
// there rather than replacing it. See [`chipsWidget`] for why these are not
// tick boxes: every one of them is legally open, and a picker would make the
// unusual answer unsayable.
const CHIPPED = {{
  // No chips for the large and extended communities: neither has values with
  // a meaning anybody agreed on — they are `<asn>:<n>:<n>` and `rt:<asn>:<n>`,
  // local conventions all the way down — and a chip offering one would be this
  // console recommending a number it made up.
  "protocols bgp": {{ network: configuredSubnets, community: () => WELL_KNOWN_COMMUNITIES }},
  "policy route-map": {{
    "set community": () => WELL_KNOWN_COMMUNITIES,
    "set add-community": () => WELL_KNOWN_COMMUNITIES,
  }},
  // Who may ask this box a question. The appliance takes prefixes here, not
  // zone names — so what is offered is the prefixes the zones actually sit in,
  // which is what "let the office network use the resolver" means when it is
  // written down. Anything else is still typed, since the answer is legally any
  // prefix and is sometimes one this box is not itself on.
  "services dns": {{ "allow-from": configuredSubnets }},
  "services ntp": {{ "allow-from": configuredSubnets }},
  "services snmp": {{ allow: configuredSubnets }},
}};
function chipsFor(key) {{
  let best = null;
  for (const prefix of Object.keys(CHIPPED)) {{
    if (!fieldPath.startsWith(prefix)) continue;
    if (!(key in CHIPPED[prefix])) continue;
    if (best === null || prefix.length >= best.length) best = prefix;
  }}
  if (best === null) return null;
  const options = CHIPPED[best][key]();
  return options.length ? options : null;
}}

// Settings that are a time of day. The appliance takes `HH:MM` and nothing
// else, which is exactly what this control produces — and it produces it in
// whatever way the operator's own platform does clocks, rather than making
// them guess whether this box wants `9:00`, `09:00` or `9am`.
const TIMES = ["schedule start", "schedule end"];

// Settings whose answers are a closed set the appliance knows and this page
// deliberately does not: the zones tzdata installed, the keymaps the console
// package carries, the locales glibc built. Four hundred timezones in a
// `<select>` is a control nobody can use and a page that takes measurably
// longer to build, and four hundred in a table compiled into this console is a
// list that goes stale against the box's own validator. So the box is asked,
// and the answers land in a `<datalist>`: type to narrow it, or open it and
// pick, and anything else the appliance would take can still be typed.
const CHOICES = {{ timezone: "timezone", keyboard: "keyboard", locale: "locale" }};
// Asked once per session. The answer is a property of the image, so re-asking
// on every render would be a request per keystroke's worth of re-layout.
const choiceCache = {{}};
// What to redraw when a list finally lands. The fetch outlives the render that
// started it, so the field that asked has already been built and said what it
// could — which, before the answers arrive, is nothing.
const choiceWaiters = {{}};
function onChoices(kind, fn) {{
  if (choiceCache[kind]) {{ fn(); return; }}
  (choiceWaiters[kind] = choiceWaiters[kind] || []).push(fn);
}}

/// The id of the shared `<datalist>` for a closed set, filled from the
/// appliance the first time something asks for it.
///
/// The id is returned straight away and the options arrive when they arrive: a
/// `<datalist>` is addressed by id, so a list that fills a moment later fills
/// every box already pointing at it. A box whose answers never arrive — an
/// appliance with no zoneinfo, a walk that never let the fetch finish — is the
/// plain box it has always been, which is the correct thing to degrade to.
function choiceList(kind) {{
  const id = "choices-" + kind;
  let list = $(id);
  if (!list) {{
    list = el("datalist", {{ id }});
    document.body.append(list);
  }}
  if (choiceCache[kind]) {{
    if (list.children.length !== choiceCache[kind].length) {{
      list.textContent = "";
      for (const one of choiceCache[kind]) list.append(el("option", {{ value: one }}));
    }}
    return id;
  }}
  if (choiceCache[kind] === undefined) {{
    // Marked as asked before the request goes out, or a mask with three of
    // these fields in it asks three times.
    choiceCache[kind] = null;
    api("/api/v1/choices/" + encodeURIComponent(kind))
      .then((r) => r.json())
      .then((body) => {{
        choiceCache[kind] = body.options || [];
        const now = $(id);
        if (now) {{
          now.textContent = "";
          for (const one of choiceCache[kind]) now.append(el("option", {{ value: one }}));
        }}
        for (const fn of choiceWaiters[kind] || []) {{ try {{ fn(); }} catch (e) {{}} }}
        choiceWaiters[kind] = [];
      }})
      // Silently: this is an offer, and a red banner because a picker could not
      // be filled would be the console complaining about its own convenience.
      .catch(() => {{ choiceCache[kind] = []; }});
  }}
  return id;
}}

/// The id of the shared suggestion list for `name`, refreshed from the
/// configuration as it stands now, or "" where there is nothing to suggest.
function offerList(name) {{
  const options = (OFFERS[name] || (() => []))();
  const id = "offer-" + name;
  let list = $(id);
  if (!options.length) {{
    if (list) list.remove();
    return "";
  }}
  if (!list) {{
    list = el("datalist", {{ id }});
    document.body.append(list);
  }}
  list.textContent = "";
  for (const one of options) list.append(el("option", {{ value: one }}));
  return id;
}}

// The object a form is about, so its own name can be kept out of the choices
// it offers. Set around a render rather than threaded through every call.
let fieldSubject = "";

/// A setting with two states and a third condition: not set at all.
///
/// A dropdown of "", "true", "false" made every one of these read as a
/// question with three answers, when the question is "is this on?" and the
/// third state is "you have not said". So the state is a switch, and not
/// having said is its own resting appearance — greyed, knob left, and the word
/// beside it says so rather than claiming "off". Operating it commits to on or
/// off; `use default` puts it back to unsaid, which is the only way an
/// operator can hand the decision back to the appliance.
///
/// The `<select>` inside carries the value. It is the same three options the
/// field always had, so everything that reads a widget — staging, the tests
/// that fill a mask — goes on seeing one control with a `.value`, and the
/// switch is what a person operates.
function switchWidget(key, value, name) {{
  const box = el("span", {{ class: "switch" }});
  const carrier = el("select", {{ class: "carrier" }});
  for (const option of ["", "true", "false"]) {{
    const o = el("option", {{ value: option }});
    if (option === (value || "")) o.setAttribute("selected", "selected");
    carrier.append(o);
  }}
  // A `<label>` cannot name a button, so the switch carries its own name.
  const knob = el("button", {{
    class: "knob", type: "button", role: "switch", "aria-label": name || key,
  }});
  const state = el("span", {{ class: "switchstate" }});
  const clear = el("button", {{ class: "suggest", type: "button", text: "use default" }});
  // What the appliance does with this one left alone: a word for a constant,
  // a phrase where the answer is another setting.
  const known = defaultOf(key);
  const unset = !known ? "not set"
    : known === "on" || known === "off" ? "not set — " + known + " by default"
    : "not set — " + known;
  const paint = () => {{
    const v = carrier.value;
    knob.setAttribute("data-state", v || "unset");
    knob.setAttribute("aria-checked", v === "true" ? "true" : "false");
    state.textContent = v === "true" ? "on" : v === "false" ? "off" : unset;
    clear.classList.toggle("hidden", !v);
  }};
  const put = (v) => {{
    carrier.value = v;
    paint();
    box.dispatchEvent(new Event("change"));
  }};
  // Native button activation covers pointer release, Enter, Space and assistive
  // clicks exactly once. A cancelled touch/scroll must not change policy.
  knob.onclick = (e) => {{
    e.preventDefault();
    put(carrier.value === "true" ? "false" : "true");
  }};
  clear.onclick = (e) => {{ e.preventDefault(); put(""); }};
  // Anything that sets the carrier directly — a test filling a mask, the
  // coverage walk — still moves the switch.
  carrier.addEventListener("change", paint);
  Object.defineProperty(box, "value", {{
    get: () => carrier.value,
    set: (v) => {{ carrier.value = String(v || ""); paint(); }},
  }});
  box.append(carrier, knob, state, clear);
  paint();
  return box;
}}

/// A whole number the appliance bounds, with its unit beside it.
///
/// The bounds are the grammar's, so the box refuses what the CLI would refuse —
/// at the keyboard rather than at commit — and the arrow keys and the spinner
/// step through the range. The unit sits next to the figure instead of inside
/// the label, because it belongs to the value.
function numberWidget(key, value, bounds) {{
  const [min, max, unit] = bounds;
  // A bare grey figure is how a default reads in a box that only takes figures.
  // Only the figure: a box this narrow holds a number and not the sentence
  // around one, and the sentence is under the field where it fits.
  const input = el("input", {{
    type: "number", inputmode: "numeric", value: value || "",
    placeholder: defaultHead(key) || exampleOf(key) || String(min ?? 0),
  }});
  if (min !== null && min !== undefined) input.setAttribute("min", String(min));
  if (max !== null && max !== undefined) input.setAttribute("max", String(max));
  if (!unit) return input;
  const box = el("span", {{ class: "num" }}, [input, el("span", {{ class: "unit", text: unit }})]);
  Object.defineProperty(box, "value", {{
    get: () => input.value,
    set: (v) => {{ input.value = v; }},
  }});
  for (const kind of ["input", "change"]) {{
    input.addEventListener(kind, () => box.dispatchEvent(new Event(kind)));
  }}
  return box;
}}

/// A box you type into, with the answers this appliance already has beside it.
///
/// A router id must be one of this box's own addresses in every configuration
/// anybody actually runs, and is legally any 32-bit value — so a picker would
/// make the unusual answer unsayable and a bare box makes the usual one a
/// memory test. The `<datalist>` was meant to be the middle ground and is not
/// one: it shows nothing until somebody types, so the offer only ever reached
/// an operator who already knew what to type. The list is given a control.
/// An option is either a bare value or a value with a name for it: a port
/// picker that lists `443` says less than one that lists `443 · https`, and
/// what goes in the box is still `443`.
const optValue = (o) => (o && typeof o === "object" ? o.value : o);
const optLabel = (o) => (o && typeof o === "object" ? o.label : o);

let controlSerial = 0;
function comboWidget(input, options, label = "this field") {{
  const box = el("span", {{ class: "combo" }}, [input]);
  const menu = el("div", {{ class: "menu hidden", id: "suggestions-" + (++controlSerial) }});
  let caret;
  const close = () => {{ menu.classList.add("hidden"); caret?.setAttribute("aria-expanded", "false"); }};
  for (const option of options) {{
    const one = optValue(option);
    menu.append(el("button", {{
      class: "choice", type: "button", text: optLabel(option),
      onclick: (e) => {{
        e.preventDefault();
        input.value = one;
        close();
        input.focus();
        // Through the input, so everything listening to the field — the hint,
        // the mask that folds by what is chosen, the not-staged-yet mark —
        // hears a value arriving the same way it hears one typed.
        for (const kind of ["input", "change"]) input.dispatchEvent(new Event(kind));
      }},
    }}));
  }}
  caret = el("button", {{
    class: "caret", type: "button", text: "▾",
    "aria-label": "Show suggestions for " + label, "aria-controls": menu.id, "aria-expanded": "false",
    onclick: (e) => {{ e.preventDefault();
      const open = menu.classList.contains("hidden");
      menu.classList.toggle("hidden", !open); caret.setAttribute("aria-expanded", String(open));
    }},
  }});
  box.append(caret, menu);
  box.addEventListener("keydown", (e) => {{
    if (e.key === "Escape" && !menu.classList.contains("hidden")) {{
      e.preventDefault(); e.stopPropagation(); close(); caret.focus();
    }} else if (e.key === "ArrowDown" && e.target === caret) {{
      e.preventDefault(); menu.classList.remove("hidden"); caret.setAttribute("aria-expanded", "true");
      menu.querySelector("button")?.focus();
    }}
  }});
  // Leaving the field closes it: a menu left open over the next row is a menu
  // about a field nobody is looking at any more.
  box.addEventListener("focusout", (e) => {{
    if (!box.contains(e.relatedTarget)) close();
  }});
  Object.defineProperty(box, "value", {{
    get: () => input.value,
    set: (v) => {{ input.value = String(v === null || v === undefined ? "" : v); }},
  }});
  for (const kind of ["input", "change"]) {{
    input.addEventListener(kind, () => box.dispatchEvent(new Event(kind)));
  }}
  return box;
}}

/// A list you type into, with the usual answers as chips beside it.
///
/// The middle ground a picker cannot reach and a bare box will not offer. A
/// BGP community is legally any 32-bit pair and is `no-export` nine times out
/// of ten; the networks a router originates are usually the ones configured on
/// it and occasionally are not. Tick boxes would make the tenth case unsayable
/// and a bare box makes the nine a memory test, so the offers *add themselves*
/// to whatever is in the box rather than replacing it — which is the one
/// behaviour a `combo` cannot have, because a list is not one value.
function chipsWidget(input, options) {{
  const box = el("span", {{ class: "chips" }}, [input]);
  const row = el("span", {{ class: "chiprow" }});
  const parts = () => input.value.split(",").map((s) => s.trim()).filter(Boolean);
  const chips = [];
  for (const option of options) {{
    const one = optValue(option);
    const chip = el("button", {{
      class: "chip", type: "button", text: optLabel(option),
      // Not "add": a chip an operator ticked on by mistake has to come off
      // again, and the only other way is to find it in a comma-separated line.
      onclick: (e) => {{
        e.preventDefault();
        const have = parts();
        const at = have.indexOf(one);
        if (at === -1) have.push(one); else have.splice(at, 1);
        input.value = have.join(",");
        for (const kind of ["input", "change"]) input.dispatchEvent(new Event(kind));
      }},
    }});
    chips.push([chip, one]);
    row.append(chip);
  }}
  const paint = () => {{
    const have = new Set(parts());
    for (const [chip, one] of chips) chip.classList.toggle("on", have.has(one));
  }};
  input.addEventListener("input", paint);
  input.addEventListener("change", paint);
  box.append(row);
  Object.defineProperty(box, "value", {{
    get: () => input.value,
    set: (v) => {{ input.value = String(v === null || v === undefined ? "" : v); paint(); }},
  }});
  for (const kind of ["input", "change"]) {{
    input.addEventListener(kind, () => box.dispatchEvent(new Event(kind)));
  }}
  paint();
  return box;
}}

let secretFieldSerial = 0;
function secretWidget(name, value) {{
  const input = el("input", {{
    id: "secret-field-" + (++secretFieldSerial), type: "password",
    value: value || "", autocomplete: "off", spellcheck: "false",
  }});
  const button = el("button", {{
    class: "btn", type: "button", text: "Show", "aria-label": "Show " + name,
    "aria-pressed": "false",
    onclick: () => {{
      const visible = input.type === "password";
      input.type = visible ? "text" : "password";
      button.textContent = visible ? "Hide" : "Show";
      button.setAttribute("aria-label", (visible ? "Hide " : "Show ") + name);
      button.setAttribute("aria-pressed", String(visible));
    }},
  }});
  const box = el("span", {{ class: "secretfield" }}, [input, button]);
  Object.defineProperty(box, "value", {{
    get: () => input.value,
    set: (v) => {{ input.value = String(v || ""); }},
  }});
  for (const kind of ["input", "change"]) {{
    input.addEventListener(kind, () => box.dispatchEvent(new Event(kind)));
  }}
  return box;
}}

function isUpdateSigningKey(key, path = fieldPath) {{
  return key === "public-key" && (path === "update" || path.startsWith("update channel "));
}}

function isUpdateChannelUrl(key, path = fieldPath) {{
  return key === "url" && (path === "update" || path.startsWith("update channel "));
}}

function updateSigningKeyValue(value) {{
  const raw = String(value || "");
  // Whitespace is valid filename material, not PEM formatting. Do not
  // silently replace a configured key reference with a different pathname.
  return raw.startsWith("file:") ? raw : raw.trim();
}}

function updateSigningKeyError(value) {{
  if (value.startsWith("file:")) {{
    return value.length > 5 && new TextEncoder().encode(value.slice(5)).length <= 4096 && !/[\u0000-\u001f\u007f-\u009f]/.test(value)
      ? "" : "Use file: followed by the public-key file path.";
  }}
  const begin = "-----BEGIN PUBLIC KEY-----", end = "-----END PUBLIC KEY-----";
  const problem = "Use an Ed25519 PUBLIC KEY PEM or file:/etc/sentinel/release.pem.";
  if (value.length > 4096 || !value.startsWith(begin) || !value.endsWith(end)) return problem;
  const body = value.slice(begin.length, -end.length).replace(/[ \t\r\n\f\v]/g, "");
  try {{
    const der = atob(body), prefix = [48,42,48,5,6,3,43,101,112,3,33,0];
    return der.length === 44 && btoa(der) === body && prefix.every((byte, i) => der.charCodeAt(i) === byte) ? "" : problem;
  }} catch {{ return problem; }}
}}

function displayedUpdateKey(value) {{
  const key = updateSigningKeyValue(value);
  if (!key || key.startsWith("file:") || updateSigningKeyError(key)) return key;
  const body = key.slice("-----BEGIN PUBLIC KEY-----".length, -"-----END PUBLIC KEY-----".length).replace(/[ \t\r\n\f\v]/g, "");
  return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----";
}}

function fieldWidget(field, value) {{
  // A heading, not a setting: eighteen inputs in one flat grid is a form nobody
  // reads top to bottom, and the groups are how an operator already thinks
  // about the protocol — where it speaks, how fast, who it trusts.
  if (field[0] === "#") return null;
  if (isSecretField(field)) return secretWidget(field[1], value);
  if (isUpdateSigningKey(field[0])) {{
    const box = el("textarea", {{ class: "resize-none", rows: "4", spellcheck: "false",
      placeholder: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----" }});
    box.value = displayedUpdateKey(value);
    return box;
  }}
  // A field that points at something the appliance already has is a choice,
  // not a spelling test. A key that carries its path — `import bgp`, `export
  // ospf` — is answered by the first word: what may go there is decided by the
  // setting, not by which protocol it is about. Except where the path says
  // otherwise, which is what `vocabularyFor` is looking up.
  const vocab = vocabularyFor(field[0]);
  let vocabulary = vocab ? vocab() : null;
  // Nothing may point at itself: a bond offered as its own member is a choice
  // whose only outcome is the appliance saying no.
  if (vocabulary && fieldSubject) {{
    vocabulary = vocabulary.filter((option) => option !== fieldSubject);
  }}
  if (vocabulary) {{
    // Whatever is set is offered, even where the vocabulary does not know it:
    // a picker that quietly drops a value it cannot account for turns "I edited
    // the description" into "I deleted the time zone", and the operator finds
    // out from the diff.
    //
    // A repeatable setting is ticked, a single one is chosen. Which it is comes
    // from the field itself — OSPF speaks on several interfaces, a VRRP group
    // holds its address on exactly one.
    if (field[3]) return multiPick(vocabulary, value, " (not declared)");
    if (value && !vocabulary.includes(value)) vocabulary = [value, ...vocabulary];
    const sel = el("select", {{}});
    for (const option of ["", ...vocabulary]) {{
      const o = el("option", {{ value: option, text: option === "" ? "(none)" : option }});
      if (option === (value || "")) o.setAttribute("selected", "selected");
      sel.append(o);
    }}
    return sel;
  }}
  if (field[2] && field[3]) return multiPick(field[2].filter(Boolean), value);
  // Two states and "not said" is not a dropdown of three words.
  if (isBool(field[2])) return switchWidget(field[0], value, field[1]);
  if (!field[2]) {{
    // A time of day is not free text and not a figure: the platform already has
    // a control for one, and it is the only one that cannot be typed wrong.
    //
    // With one caution. The appliance's own parser takes `9:00` as readily as
    // `09:00`, and a `type=time` input refuses anything unpadded — it would
    // have shown an empty box for a window somebody had configured, and then
    // staged a delete of it. So the value is padded on the way in, and a value
    // that is not a time at all keeps the plain box it came from rather than
    // disappearing into a control that will not hold it.
    if (TIMES.includes(field[0])) {{
      const hhmm = String(value || "").match(/^(\d{{1,2}}):(\d{{1,2}})$/);
      if (!value || hhmm) {{
        const padded = hhmm
          ? hhmm[1].padStart(2, "0") + ":" + hhmm[2].padStart(2, "0") : "";
        return el("input", {{ type: "time", value: padded }});
      }}
    }}
    // A repeatable setting is a list typed as one line, so it is not a figure
    // even where each item is one.
    const bounds = boundsOf(field[0]);
    if (!field[3] && bounds && !ranged(field[0])) {{
      return numberWidget(field[0], value, bounds);
    }}
    // The placeholder carries the appliance's own default, or an example of the
    // shape where the format is not obvious, or nothing. Never the label again:
    // "hold time" under a box labelled "Hold time" is a word doing no work.
    // The value of the default, not the sentence about it: what a box this wide
    // cannot hold goes under the field, where it can be read to the end.
    const fallback = defaultHead(field[0]);
    const shape = exampleOf(field[0]);
    const box = el("input", {{
      type: field[0] === "url" ? "url" : "text",
      value: value || "",
      placeholder: fallback ? defaultLabel(fallback) : shape ? "e.g. " + shape : "",
    }});
    // A closed set too long to be a dropdown: the box keeps the keyboard and
    // the appliance's own answers drop out of it.
    if (CHOICES[field[0]]) {{
      box.setAttribute("list", choiceList(CHOICES[field[0]]));
      return box;
    }}
    // A list with usual answers gets them as chips, which add rather than
    // replace — see [`chipsWidget`].
    const chips = field[3] ? chipsFor(field[0]) : null;
    if (chips) return chipsWidget(box, chips);
    // What the appliance would answer with, offered from the box itself. Not a
    // `<select>`: these are suggestions, and the field still takes anything the
    // CLI takes — a router id is usually one of this box's addresses and is
    // legally any 32-bit value.
    const scoped = field[3] ? null : offersFor(field[0]);
    const offers = scoped || (OFFERED[field[0]]
      ? (OFFERS[OFFERED[field[0]]] || (() => []))() : []);
    if (!offers.length) return box;
    // The shared `<datalist>` only exists for the offers that are named in
    // `OFFERS`; a path-scoped one is the menu on the control and nothing else,
    // since a list keyed by field name alone would be the wrong list on the
    // next mask that has a `port` in it.
    if (!scoped) {{
      const offered = offerList(OFFERED[field[0]]);
      if (offered) box.setAttribute("list", offered);
    }}
    return comboWidget(box, offers, field[1]);
  }}
  const sel = el("select", {{}});
  const fallback = defaultOf(field[0]);
  // Whatever is set is offered, even where the list does not have it: a
  // WireGuard link's `type` is set by the VPN section and is deliberately not
  // in this list, and a dropdown that quietly falls back to its first entry
  // would read as unset — and then stage a command deleting it.
  const options = value && !field[2].includes(value) ? [value, ...field[2]] : field[2];
  for (const opt of options) {{
    const o = el("option", {{
      value: opt,
      text: opt === "" ? (fallback ? defaultLabel(fallback) : "(unset)") : opt,
    }});
    if (opt === (value || "")) o.setAttribute("selected", "selected");
    sel.append(o);
  }}
  return sel;
}}

// "default 1500" for a value, "defaults to \u2026" for a phrase: a default is
// sometimes another setting rather than a constant, and "default the router id"
// is not a sentence anybody wrote on purpose.
const defaultLabel = (v) => (v.includes(" ") ? "defaults to " + v : "default " + v);

// Ranged port matches remain text: a number input would erase valid lists and
// ranges. Validate their structure before staging, using the backend's limit.
const FIREWALL_PORT_RANGE_MAX = {max_port_range};
function firewallPortsError(value) {{
  for (const entry of value.split(",").map((part) => part.trim()).filter(Boolean)) {{
    const match = entry.match(/^(\+?\d+)(?:\s*-\s*(\+?\d+))?$/);
    if (!match) return "Use ports 1–65535, separated by commas, or ranges such as 8000-8100.";
    const start = Number(match[1]), end = match[2] === undefined ? start : Number(match[2]);
    if (start < 1 || start > 65535 || end < 1 || end > 65535) return "Ports must be 1–65535.";
    if (start > end) return "Range start must not exceed its end.";
    if (end - start + 1 > FIREWALL_PORT_RANGE_MAX) return "Limit each range to " + FIREWALL_PORT_RANGE_MAX + " ports.";
  }}
  return "";
}}

// Blur/native change and delayed hints can run during pointer-down, before the
// eventual click. Revealing feedback then can move the pressed target out from
// under pointer-up and lose the click. Keep one shared queue for every grammar
// form; keyboard blur remains immediate, and validation on Add/Stage is never
// delayed or bypassed.
const validationPointers = new Set();
const deferredBlurChecks = new Set();
function flushBlurChecks() {{
  setTimeout(() => {{
    if (validationPointers.size) return;
    const pending = [...deferredBlurChecks]; deferredBlurChecks.clear();
    for (const check of pending) check();
  }}, 0);
}}
document.addEventListener("pointerdown", (event) => validationPointers.add(event.pointerId), true);
for (const type of ["pointerup", "pointercancel"]) {{
  document.addEventListener(type, (event) => {{
    validationPointers.delete(event.pointerId); flushBlurChecks();
  }}, true);
}}
window.addEventListener("blur", () => {{ validationPointers.clear(); flushBlurChecks(); }});

// Associate the shared field's hint/error with the actual input, including
// composite number/secret/suggestion widgets. Client checks prevent malformed
// staging; the complete appliance schema remains the final validator.
function bindField(field, widget, hint, label = field[1], required = false) {{
  const input = widget.matches("input,select,textarea") ? widget
    : widget.querySelector('button[role="switch"]')
      || [...widget.querySelectorAll("input,select,textarea")].find((node) => node.type !== "checkbox" && !node.hidden);
  if (!input) {{
    widget.setAttribute("role", "group"); widget.setAttribute("aria-label", label);
    return () => true;
  }}
  if (!input.id) input.id = "field-" + (++controlSerial);
  // Wrapping labels remain the visible owner; matrices and composite switches
  // need the complete row/column or group name as well.
  input.setAttribute("aria-label", label);
  hint.id = input.id + "-hint";
  const error = el("span", {{ class: "field-error hidden", id: input.id + "-error" }});
  hint.after(error);
  input.setAttribute("aria-describedby", hint.id + " " + error.id);
  input.setAttribute("aria-errormessage", error.id);
  // Capture the owner now: fieldPath changes while other forms are rendered.
  const firewallPorts = field[0] === "port" && fieldPath.startsWith("firewall rule");
  const updateKey = isUpdateSigningKey(field[0]);
  const updateUrl = isUpdateChannelUrl(field[0]);
  // Entries this account reads only as markers, as the field was filled.
  const hidden = field[3] === "each" ? hiddenCount(listOf(widget.value)) : 0;
  let touched = false;
  const check = (show = true) => {{
    let message = "";
    const value = updateKey ? updateSigningKeyValue(widget.value) : String(widget.value || "").trim();
    if (required && !value) message = "Set " + label.toLowerCase() + ".";
    else if (hidden && value && hiddenCount(listOf(value)) !== hidden) {{
      message = "This account cannot read these entries, so it cannot pick one out. Keep every "
        + REDACTED_MARK + ", or clear the field to remove them all.";
    }}
    else if (updateKey && value) message = updateSigningKeyError(value);
    else if (updateUrl && value && !(value.startsWith("https:" + "//") || value.startsWith("file://"))) {{
      message = "Use an https:" + "// or file:// update URL.";
    }}
    else if (firewallPorts && value) message = firewallPortsError(value);
    else if (input.type === "number") {{
      if (input.validity.badInput || value && !/^\d+$/.test(value)) message = "Enter a whole number.";
      else if (value && (input.validity.rangeUnderflow || input.validity.rangeOverflow)) {{
        message = input.min && input.max ? "Enter " + input.min + "–" + input.max + "."
          : input.min ? "Enter " + input.min + " or more." : "Enter " + input.max + " or less.";
      }}
    }} else if (input.type === "url" && value && input.validity.typeMismatch) {{
      message = "Enter a complete URL, for example https:" + "//updates.example.com.";
    }}
    if (show) {{
      error.textContent = message; error.classList.toggle("hidden", !message);
      input.setAttribute("aria-invalid", String(!!message));
    }}
    return !message;
  }};
  input.addEventListener("input", () => {{ touched = true; check(); }});
  const blurCheck = () => {{ if (input.isConnected) check(); }};
  input.addEventListener("blur", () => {{
    touched = true;
    if (validationPointers.size) deferredBlurChecks.add(blurCheck);
    else blurCheck();
  }});
  widget.addEventListener("change", () => {{ if (touched) check(); }});
  return check;
}}

// A field whose choices are exactly yes and no, however the table spells them.
function isBool(options) {{
  if (!options || options.length !== 3) return false;
  return options[0] === "" && options.includes("true") && options.includes("false");
}}

// A form that asks for everything asks for nothing in particular.
//
// `form` describes what an operator actually has to decide: `essential` is what
// is on screen from the start, and `byValue` narrows the rest by what they have
// already chosen — a bond has no VLAN id and a VLAN has no members, and showing
// both to everybody is why creating an interface felt like filling in a form
// about somebody else's network. Everything hidden is still there, one click
// away, and can be set later or never.
//
// `only` answers a different question, and it is the one "More settings" got
// wrong: not what is worth deciding first, but what this thing *has*. A plain
// ethernet link has no PPPoE password however deep you dig, and the appliance
// says so — `pppoe credentials require type = "pppoe"` — so a mask that offers
// one is describing a box that does not exist. Each entry names the values of
// `only.key` the setting applies to, or tests the whole form where it depends
// on more than one field. `only.watch` is what re-runs the test.
//
// Two rules keep this honest. A setting that is already set stays on screen
// whatever the type says, because hiding a value somebody configured is how a
// console starts lying about the box; and nothing becomes unreachable, because
// choosing the type reveals its settings and every type can be chosen.
function fieldGrid(fields, row, required, form) {{
  const widgets = fields.map((f) => fieldWidget(f, row && row[f[0]]));
  // The mask is a stack of groups, and a group is a spread: its heading stands
  // in the margin column and its fields keep the measure beside it. Eighteen
  // inputs in one flat grid under a rule of small caps is a questionnaire; the
  // groups are how an operator already thinks about the thing being set — where
  // it speaks, how fast, who it trusts — so they are given the page's own shape
  // rather than a heading row cutting the fields in half.
  const grid = el("div", {{ class: "mask" }});
  const checks = [];
  const summary = el("p", {{ class: "err formerr hidden", role: "alert" }});
  const validate = () => {{
    const valid = checks.map((check) => check());
    const passed = valid.every(Boolean);
    summary.textContent = passed ? "" : "Correct the highlighted fields before staging.";
    summary.classList.toggle("hidden", passed);
    summary.classList.toggle("formerr", !passed);
    if (!summary.parentNode) grid.append(summary);
    if (passed) return true;
    const first = grid.querySelector('[aria-invalid="true"]');
    // A folded field with a rejected value must be reachable for correction.
    for (let node = first?.parentElement; node && node !== grid; node = node.parentElement) node.classList.remove("hidden");
    first?.focus(); first?.scrollIntoView({{ block: "center", behavior: "instant" }});
    return false;
  }};
  // Fields that come before the first heading belong to no group and lead the
  // mask. The body is empty for a mask that starts with a heading, and an empty
  // one takes no room.
  let body = el("div", {{ class: "grid" }});
  grid.append(body);
  // What the form holds right now, for the hints that depend on more than
  // their own field — a bond's MTU is a fact about its members.
  const values = () => {{
    const out = {{}};
    fields.forEach((f, i) => {{ if (widgets[i]) out[f[0]] = widgets[i].value || ""; }});
    return out;
  }};
  const boxes = [];   // the element per field or group, so it can be hidden
  // A mask whose fields are one question asked about several things, laid out
  // as the table it already is. Sixteen dropdowns down a page under two
  // headings is the same information as nine rows and two columns, in twice
  // the room and without saying which of the sixteen is which — the labels
  // repeat ("BGP", "BGP") because the *heading* is carrying half the meaning,
  // and a heading is a long way from the ninth control under it.
  //
  // The field table is untouched: the matrix says how to fold it, and a key
  // like `import bgp` is found by its column and its row. It is the same
  // widgets, the same staging, the same `fieldLines` — only the arrangement.
  if (form && form.matrix) {{
    const spec = form.matrix;
    const at = new Map();
    fields.forEach((f, i) => at.set(f[0], i));
    const head = el("tr", {{}}, [
      el("th", {{ text: spec.corner || "" }}),
      ...spec.cols.map((c) => el("th", {{ text: c[1] }})),
    ]);
    const rows = el("tbody", {{}});
    for (const [rowKey, rowLabel] of spec.rows) {{
      const tr = el("tr", {{}}, [el("th", {{ class: "mtxrow", text: rowLabel }})]);
      for (const col of spec.cols) {{
        const i = at.get(col[0] + " " + rowKey);
        const cell = el("td", {{}});
        if (i === undefined) {{
          // Not a gap in the console: the appliance has no such setting, and a
          // blank box that stages nothing would be a worse way of saying so.
          cell.append(el("span", {{ class: "sub", text: "—" }}));
        }} else {{
          const hint = el("span", {{ class: "hint" }});
          const cellBox = el("label", {{ class: "field w-m" }}, [widgets[i], hint]);
          boxes[i] = cellBox;
          cell.append(cellBox);
          wireHint(fields[i], widgets[i], hint, values, true);
          checks.push(bindField(fields[i], widgets[i], hint, rowLabel + " " + col[1]));
        }}
        tr.append(cell);
      }}
      rows.append(tr);
    }}
    // Every field needs a box, including the headings the table replaces: the
    // fold below walks both lists in step.
    fields.forEach((f, i) => {{ if (!boxes[i]) boxes[i] = el("div", {{}}); }});
    // Onto the mask, not into its first row: a row is a grid of 232px columns,
    // and a table dropped into one of them is a table 232px wide with the other
    // nine tenths of it behind a scrollbar.
    grid.append(el("div", {{ class: "tblwrap" }}, [
      el("table", {{ class: "mtx" }}, [el("thead", {{}}, [head]), rows]),
    ]));
    return {{ grid, widgets, more: null, refresh: () => {{}}, validate }};
  }}
  fields.forEach((f, i) => {{
    if (!widgets[i]) {{
      body = el("div", {{ class: "grid" }});
      const section = el("section", {{ class: "spread" }}, [
        el("div", {{ class: "margin" }}, [el("h4", {{ class: "fieldgroup", text: f[1] }})]),
        body,
      ]);
      grid.append(section);
      // The group, not its heading: a heading hidden above fields still on
      // screen is a set of settings with nothing saying what they are.
      boxes.push(section);
      return;
    }}
    // The one field that has to be filled says so where it is, not only in the
    // message you get after pressing the button.
    // The unit belongs to the value, so where the box carries it the label
    // stops saying it too: "Refresh (s)" beside a box that already says `s` is
    // the same word twice.
    const unit = widgets[i].classList && widgets[i].classList.contains("num")
      ? (boundsOf(f[0]) || [])[2] : null;
    const secret = widgets[i].classList && widgets[i].classList.contains("secretfield");
    const label = el(secret ? "label" : "span", {{
      text: unit && f[1].endsWith(" (" + unit + ")")
        ? f[1].slice(0, -(unit.length + 3)) : f[1],
    }});
    if (secret) label.setAttribute("for", widgets[i].querySelector("input").id);
    if (required && f[0] === required) label.append(el("span", {{ class: "req", text: "required" }}));
    const hint = el("span", {{ class: "hint" }});
    // A `<label>` around a set of `<label>`s makes every click in the dead
    // space tick the first checkbox — nested labels are invalid, and the outer
    // one adopts the first control in tree order. A switch is the same problem
    // the other way round: the only labelable thing inside it is the hidden
    // value, so a click on the row would open a dropdown nobody can see.
    const kind = (widgets[i].classList && widgets[i].className) || "";
    const owns = kind.includes("pick") || kind.includes("switch") || secret;
    // A set of tick boxes needs the run; a single figure does not, and neither
    // does a switch — two states take less room than a sentence, not more.
    const size = widgets[i].tagName === "TEXTAREA" || kind.includes("pick") || kind.includes("chips") ? " w-l"
      : kind.includes("switch") ? " w-auto"
      : (WIDTH[f[0]] ? " " + WIDTH[f[0]] : " w-m");
    const box = el(owns ? "div" : "label", {{ class: "field" + size }}, [label, widgets[i], hint]);
    // A value the console can produce, offered rather than demanded.
    if (SUGGEST[f[0]]) {{
      label.append(el("button", {{
        class: "suggest", type: "button", text: "generate",
        onclick: (e) => {{
          e.preventDefault();
          widgets[i].value = SUGGEST[f[0]]();
          widgets[i].dispatchEvent(new Event("change"));
        }},
      }}));
    }}
    body.append(box);
    boxes.push(box);
    const repaint = wireHint(f, widgets[i], hint, values);
    checks.push(bindField(f, widgets[i], hint, f[1], f[0] === required));
    // A field filled from the appliance has nothing to say until the answer
    // comes back, and by then nobody is listening. This is how it gets a
    // second chance to say it.
    if (CHOICES[f[0]]) onChoices(CHOICES[f[0]], repaint);
  }});

  // Which fields are on screen right now. A form that gates by kind without
  // naming an `essential` few is not folded at all — it is the whole mask, with
  // the settings this kind of thing does not have left out.
  let showAll = !form || !form.essential;
  // Does this setting exist on the thing being edited at all?
  const applies = (key, now) => {{
    const rule = form && form.only && form.only.map[key];
    if (!rule) return true;
    if (typeof rule === "function") return !!rule(now, row);
    return rule.includes(now[form.only.key] || "");
  }};
  const apply = () => {{
    if (!form) return;
    const now = values();
    const chooser = form.byValue
      ? widgets[fields.findIndex((f) => f[0] === form.byValue.key)]
      : null;
    const extra = chooser ? (form.byValue.map[chooser.value] || []) : [];
    const visible = new Set([...(form.essential || []), ...extra]);
    let lastHead = null, headHasOne = false;
    fields.forEach((f, i) => {{
      if (!widgets[i]) {{
        if (lastHead) lastHead.classList.toggle("hidden", !headHasOne);
        lastHead = boxes[i];
        headHasOne = false;
        return;
      }}
      // Something already set stays visible however it was set: hiding a value
      // an operator can see in the config is how a console starts lying.
      const set = !!(row && row[f[0]]) || !!(widgets[i].value && !defaultOf(f[0]));
      const on = set || ((showAll || visible.has(f[0])) && applies(f[0], now));
      boxes[i].classList.toggle("hidden", !on);
      if (on) headHasOne = true;
    }});
    if (lastHead) lastHead.classList.toggle("hidden", !headHasOne);
  }};
  // What the shape of the mask depends on. Both events: a kind is chosen from a
  // dropdown, and `dhcp` is typed into an address.
  const watched = new Set();
  if (form && form.byValue) watched.add(form.byValue.key);
  if (form && form.only) for (const k of (form.only.watch || [form.only.key])) watched.add(k);
  fields.forEach((f, i) => {{
    if (!widgets[i] || !watched.has(f[0])) return;
    for (const kind of ["change", "input"]) widgets[i].addEventListener(kind, apply);
  }});
  // A field whose hint depends on another one has to hear about it: ticking a
  // member is what tells the MTU what it will be.
  fields.forEach((f, i) => {{
    if (!widgets[i] || !["member", "type"].includes(f[0])) return;
    widgets[i].addEventListener("change", () => {{
      fields.forEach((g, j) => {{
        if (widgets[j] && HINTS[g[0]]) widgets[j].dispatchEvent(new Event("change"));
      }});
    }});
  }});
  apply();
  return {{
    grid, widgets, validate,
    // The control that reveals the rest, for a caller that wants to place it.
    // A mask with nothing folded away has nothing to reveal.
    more: form && form.essential
      ? el("button", {{
          class: "btn", type: "button", text: "More settings",
          onclick: (e) => {{
            e.preventDefault();
            showAll = !showAll;
            e.target.textContent = showAll ? "Fewer settings" : "More settings";
            apply();
          }},
        }})
      : null,
    refresh: apply,
  }};
}}

// Settings the appliance cannot remove one at a time, and what it removes
// instead. A rule's schedule is three leaves of one thing — days, a start and
// an end — and the CLI has no `delete … schedule days`, because a window with
// no days is not a window. Emptying any of the three therefore stages `delete
// … schedule`, which is the command that exists; without this the console
// wrote one the appliance can only refuse, and the refusal took the rest of
// the batch with it.
const CLEARS = {{
  "schedule days": "schedule",
  "schedule start": "schedule",
  "schedule end": "schedule",
}};

// What an account reads in place of a secret it may not see (redact::REDACTED).
// A list of alert webhooks then reads as markers that cannot be told apart, so
// the console can neither name one of them to delete nor write one back. Such
// a list is edited by difference: kept markers stay on the appliance untouched,
// typed URLs are added, and removing a hidden entry means clearing the field
// (bindField says so rather than staging a write the appliance refuses).
const REDACTED_MARK = "__redacted__";
const listOf = (text) => String(text || "").split(",").map((one) => one.trim()).filter(Boolean);
const hiddenCount = (list) => list.filter((one) => one === REDACTED_MARK).length;

// The commands an edit becomes: a value writes, an emptied field removes. The
// difference matters — leaving a field blank has to mean "no longer set", not
// "leave whatever was there".
//
// Lists whose entries carry settings that the mask does not show. Such a list is
// edited entry by entry: clearing it would take those settings along.
const BY_ENTRY = new Set([
  "protocols babel interface", "protocols ospf interface", "protocols ospf3 interface",
]);
function fieldLines(fields, widgets, path, before) {{
  const lines = [];
  const push = (line) => {{ if (!lines.includes(line)) lines.push(line); }};
  fields.forEach((f, i) => {{
    if (!widgets[i]) return;   // a heading writes nothing
    const raw = widgets[i].value || "";
    const updateKey = isUpdateSigningKey(f[0], path);
    const v = updateKey ? updateSigningKeyValue(raw) : isSecretField(f, path) ? raw : raw.trim();
    const had = (before && before[f[0]]) || "";
    const byEntry = BY_ENTRY.has(path + " " + f[0]);
    if (!v && !byEntry) {{
      if (had) push(`delete ${{path}} ${{CLEARS[f[0]] || f[0]}}`);
      return;
    }}
    if (updateKey ? displayedUpdateKey(v) === displayedUpdateKey(had) : v === had) return;
    // A repeatable setting *adds*. Editing "CN,RU" down to "CN" by setting the
    // new value would leave RU blocked and nothing on screen would say so, so
    // the list is cleared first and then written. Not `pick`: that one names a
    // setter the appliance *assigns* — a rule's open days are replaced by the
    // command that writes them — and clearing first would delete the schedule
    // this line is halfway through rewriting.
    if (byEntry || (f[3] === "each" && hiddenCount(listOf(had)))) {{
      const was = listOf(had), now = listOf(v);
      for (const one of was) {{
        if (one !== REDACTED_MARK && !now.includes(one)) push(`delete ${{path}} ${{f[0]}} ${{one}}`);
      }}
      for (const one of now) {{
        if (one !== REDACTED_MARK && !was.includes(one)) push(`set ${{path}} ${{f[0]}} ${{one}}`);
      }}
      return;
    }}
    if (f[3] && f[3] !== "pick" && had) push(`delete ${{path}} ${{f[0]}}`);
    // Some of them take the list in one command; others take one value per
    // command, and writing a comma into those is a refusal.
    if (f[3] === "each") {{
      for (const one of v.split(",").map((one) => one.trim()).filter(Boolean)) {{
        push(`set ${{path}} ${{f[0]}} ${{one}}`);
      }}
    }} else {{
      // Peer identity is one JSON token, including spaces and escaped keys.
      // Quote protected values as well so a credential is never a CLI fragment.
      // A port list/range is ONE CLI argument even when an operator spaces its
      // commas or dash. Keep the same token encoder as credentials/identities.
      const spacedPorts = path.startsWith("firewall rule ") && f[0] === "port" && /\s/.test(v);
      // Keep PEM in one CLI token/line, never turn a literal newline into a
      // command boundary. The field-specific setter restores canonical PEM.
      const argument = isUpdateSigningKey(f[0], path) ? JSON.stringify(v.replace(/[\r\n]+/g, " "))
        : f[0] === "peer-identity" || isSecretField(f, path) || spacedPorts ? JSON.stringify(v) : v;
      if (isSecretField(f, path) && !updateKey) {{
        reviewMasks.set(`set ${{path}} ${{f[0]}} ${{argument}}`, `set ${{path}} ${{f[0]}} ••••••`);
      }}
      push(`set ${{path}} ${{f[0]}} ${{argument}}`);
    }}
  }});
  return lines;
}}

// A section-wide settings block: the same field grid, staged as one change.
// Which masks have been typed into and not staged. A change that only exists in
// the browser is the one state the console must never look calm about.
const dirty = new Set();

// A page is drawn again whenever a slow read ends, also under somebody who is
// typing. A form in use stays as it is then: one that holds what was typed and
// not staged, or that has the cursor. It is drawn anew once it is for something
// else (another object, another appliance), and after [`forgetForms`].
function keepForm(box, path, typed) {{
  const subject = target + " " + path;
  const at = document.activeElement;
  if (box.dataset.form === subject && !box.classList.contains("hidden")
    && (typed || (box.contains(at) && at.matches("input,select,textarea")))) return true;
  box.dataset.form = subject;
  delete box.dataset.typed;
  return false;
}}
// What was typed and not staged goes, when the page is asked to load again and
// when the session ends.
function forgetForms() {{
  dirty.clear();
  for (const form of document.querySelectorAll("[data-form]")) delete form.dataset.typed;
}}
// Capturing, as the controls made of several parts send events that do not bubble.
for (const kind of ["input", "change"]) {{
  document.addEventListener(kind, (event) => {{
    const box = event.target.closest?.("[data-form]");
    if (box) box.dataset.typed = "yes";
  }}, true);
}}

function settingsPanel(boxId, fields, read, path, label, form) {{
  if (keepForm($(boxId), path, dirty.has(boxId))) return;
  const current = readFields(fields, read);
  if (!configReadable && !Object.keys(current || {{}}).length) return unreadable(boxId);
  const box = $(boxId);
  box.textContent = "";
  dirty.delete(boxId);
  fieldPath = path;
  // A mask with headings shows its first group and folds the rest away, unless
  // the caller says otherwise — the first group is what somebody came to set,
  // and the rest is why the page looked like a questionnaire.
  const shape = defaultShape(fields, form, null, false);
  const {{ grid, widgets, more, validate }} = fieldGrid(fields, current, null, shape);
  maskHost(box);
  box.append(grid);
  const mark = el("span", {{ class: "pill warn hidden", text: "not staged yet" }});
  const button = el("button", {{
    class: "btn primary", text: "Stage",
    onclick: () => {{
      if (!validate()) return;
      const lines = fieldLines(fields, widgets, path, current);
      if (!lines.length) {{
        // Pressing Stage with nothing changed should say so rather than look
        // like it worked — and the mask is no longer dirty either, or Apply
        // goes on claiming there is unstaged work in it.
        dirty.delete(boxId);
        mark.classList.add("hidden");
        banner("Nothing changed in " + label + ".", "note");
        return;
      }}
      banner("");
      dirty.delete(boxId);
      mark.classList.add("hidden");
      stage(label, lines);
    }},
  }});
  for (const w of widgets) {{
    if (!w) continue;
    w.oninput = w.onchange = () => {{
      dirty.add(boxId);
      mark.classList.remove("hidden");
    }};
  }}
  const foot = el("div", {{ class: "maskfoot" }}, [button, mark]);
  foot.dataset.label = label;
  if (more) foot.append(more);
  box.append(foot);
  nameStageButtons();
}}

/// What each Stage button on the page commits.
///
/// A page that holds one mask needs no more than "Stage": there is nothing else
/// it could mean. A page that holds several writes several different nodes, and
/// three identical buttons down one scroll is a page where an operator cannot
/// tell what any of them will do — so on those, and only on those, the button
/// says the name of the block it belongs to.
///
/// Deferred, because the masks of a page are rendered one after another and the
/// first of them cannot yet see the others.
let namingStages = false;
function nameStageButtons() {{
  if (namingStages) return;
  namingStages = true;
  setTimeout(() => {{
    namingStages = false;
    for (const pane of document.querySelectorAll('[id^="view-"]')) {{
      // Only the section-wide masks. An object's own editor and its "New" panel
      // are opened deliberately, one at a time, and already say which object
      // they are about — renaming their buttons would take that away.
      const feet = [...pane.querySelectorAll(".maskfoot")]
        .filter((f) => f.dataset.label)
        .filter((f) => !f.closest(".tabpane") || !f.closest(".tabpane").classList.contains("hidden"));
      for (const foot of feet) {{
        const button = foot.querySelector(".btn.primary");
        if (!button) continue;
        button.textContent = feet.length > 1 ? "Stage " + foot.dataset.label : "Stage";
      }}
    }}
  }}, 0);
}}

// A container that holds a mask lays out nothing itself: the mask brings its own
// groups and columns, and a grid wrapped in a grid is two layouts fighting over
// the same fields.
function maskHost(box) {{
  box.classList.remove("grid");
  box.classList.add("maskhost");
}}

// The keys of a mask's first group.
//
// A mask may lead with fields that belong to no heading — EVPN's tunnel
// endpoint and encapsulation, the links intrusion detection watches — and those
// are its first group. Skipping to the first *heading* put exactly the settings
// somebody opened the page for behind "More settings" and left the rare ones on
// screen, which is the fold upside down.
// How a mask folds when its caller did not say. With groups, the first group
// is what somebody came to set. A long run with no groups at all is the same
// questionnaire without the headings, so it leads with its first few fields —
// the tables are written most-used first — and keeps the rest one click away.
// Nothing that is set is ever folded: `fieldGrid` shows a value however it got
// there.
const FLAT_FOLD = 6;
function defaultShape(fields, form, required, creating) {{
  if (form) return form;
  const keep = (lead) => (required && !lead.includes(required) ? [...lead, required] : lead);
  if (fields.some((f) => f[0] === "#")) {{
    let lead = firstGroup(fields);
    // A new object needs enough to be one: where the lead is a single choice,
    // the first group under a heading — what it matches, where it goes — is
    // part of the question, not an extra.
    if (creating && lead.length <= 2) {{
      let seen = 0;
      for (const f of fields) {{
        if (f[0] === "#") {{ if (++seen > 1) break; continue; }}
        if (seen && !lead.includes(f[0])) lead = [...lead, f[0]];
      }}
    }}
    return {{ essential: keep(lead) }};
  }}
  const keys = fields.map((f) => f[0]);
  if (keys.length <= FLAT_FOLD) return null;
  return {{ essential: keep(keys.slice(0, 4)) }};
}}

function firstGroup(fields) {{
  const lead = [];
  for (const f of fields) {{
    if (f[0] === "#") break;
    lead.push(f[0]);
  }}
  if (lead.length) return lead;
  const out = [];
  let seen = 0;
  for (const f of fields) {{
    if (f[0] === "#") {{ if (++seen > 1) break; continue; }}
    if (seen) out.push(f[0]);
  }}
  return out;
}}

// Settings whose value is a secret. A list is read over somebody's shoulder, in
// a screenshot, in a support ticket — a pre-shared key or a private key printed
// across a row is a secret nobody meant to hand out. The value is still there
// to be edited; it is simply not on the board.
//
// The names are the ones the redaction uses (`redact.rs`). The last word of a
// setting decides: `wwan password` is a password.
const SECRETS = {secrets};
// Names that stand for a secret in one place only: elsewhere a `key` is the
// number of a GRE tunnel and a `community` a BGP route tag.
const SECRET_ONLY_UNDER = {{ key: "system ha-witness", community: "services snmp" }};
function isSecretSetting(path, key) {{
  const name = String(key).split(" ").pop(), only = SECRET_ONLY_UNDER[name];
  return SECRETS.includes(name) && (!only || (path + " ").startsWith(only + " "));
}}

// One classification owns both readback redaction and editing. Otherwise adding
// a credential to an ordinary settings mask silently creates a plaintext input.
function isSecretField(field, path = fieldPath) {{
  return field[4] === "secret" || isSecretSetting(path, field[0]);
}}

function shown(field, value, path = fieldPath) {{
  if (!isSecretField(field, path)) return value;
  return value ? "set" : "";
}}

// The columns a list of these objects gets: the settings at least one of them
// actually carries, in the order the field table gives them. A column head is
// the promise a card list cannot make — that the value under it means the same
// thing in every row. Four, because a fifth pushes the controls off the measure
// and the rest is one click away in the editor anyway.
function objectColumns(o) {{
  const out = [];
  // A detail such as `offload gro` must not push the zone or the address out.
  const detail = (f) => f[0].includes(" ");
  for (const f of [...o.fields.filter((f) => !detail(f)), ...o.fields.filter(detail)]) {{
    if (f[0] === "#") continue;
    if (!o.rows.some((r) => r[f[0]])) continue;
    out.push(f);
    if (out.length === 4) break;
  }}
  return out;
}}

// One object as a row: what it is, then what it is set to, then its controls.
// Editing opens the same field grid the add panel uses, in a row directly
// beneath it — an operator should not have to learn two shapes for one job.
//
// Settings whose value is a secret. A list is read over somebody's shoulder, in
// a screenshot, in a support ticket — a pre-shared key or a private key printed
// across a row is a secret nobody meant to hand out. The value is still there
// to be edited; it is simply not on the board.
function objectCard(o, row, cols, span) {{
  const path = o.path(row.name);
  fieldSubject = row.name;
  fieldPath = path;

  const b = o.badge ? o.badge(row) : null;
  const tr = el("tr", {{ class: (b && b.cls) || "" }});
  // The colour bar rides the first cell, and the first cell is whichever of the
  // two the list actually has.
  if (o.badge) {{
    tr.append(el("td", {{ class: "mark" }},
      b ? [el("span", {{ class: "act " + (b.cls || ""), text: b.text }})] : []));
  }}
  tr.append(el("td", {{ class: o.badge ? "" : "mark" }},
    [el("span", {{ class: "val", text: row.name }})]));
  if (o.live) tr.append(el("td", {{}}, [o.live.cell(row)]));
  for (const f of cols) {{
    const v = shown(f, row[f[0]], path);
    tr.append(el("td", {{}}, [el("span", {{ class: "val dim", text: v || "—" }})]));
  }}

  // The editor is a row of its own, spanning the board, so opening one does not
  // deform the columns of the twelve objects around it.
  const editrow = el("tr", {{ class: "editrow hidden" }});
  const cell = el("td", {{ colspan: String(span) }});
  editrow.append(cell);
  const open = o.open?.get(path);
  if (open) {{
    cell.append(...open.parts);
    editrow.dataset.form = target + " " + path;
    editrow.dataset.typed = open.typed;
    editrow.classList.remove("hidden");
  }}

  const edit = el("button", {{
    class: "btn", text: "Edit",
    onclick: () => {{
      if (!editrow.classList.contains("hidden")) {{ editrow.classList.add("hidden"); return; }}
      cell.textContent = "";
      fieldSubject = row.name;
      fieldPath = path;
      const {{ grid, widgets, more, validate }} = fieldGrid(
        o.fields, row, null, defaultShape(o.fields, o.form, o.required, true));
      const stageit = el("button", {{
        class: "btn primary", text: "Stage",
        onclick: () => {{
          if (!validate()) return;
          const lines = fieldLines(o.fields, widgets, path, row);
          // `stage` drops an empty list without a word, which reads as "it
          // worked" — the settings masks already say so, and this must too.
          if (!lines.length) {{
            banner("Nothing changed in " + o.noun.toLowerCase() + " " + row.name + ".", "note");
            return;
          }}
          banner("");
          // The list may have been drawn again around this editor.
          delete stageit.closest("tr").dataset.typed;
          stage(`${{o.noun}} ${{row.name}}`, lines);
        }},
      }});
      const foot = el("div", {{ class: "maskfoot" }}, [stageit]);
      if (more) foot.append(more);
      cell.append(grid, foot);
      editrow.dataset.form = target + " " + path;
      delete editrow.dataset.typed;
      editrow.classList.remove("hidden");
    }},
  }});
  // Most objects are removed by deleting them. A few the appliance switches off
  // with a verb of its own — a DHCP server and a router advertisement are turned
  // on by one, so they are turned off by the other — and a console that spells
  // the same act a second way is a second grammar to keep in step.
  const off = o.off && o.off(row);
  const del = el("button", {{
    class: "btn danger", text: off ? off.label : "Delete",
    onclick: () => stage(
      off ? `${{off.label}} ${{o.noun.toLowerCase()}} ${{row.name}}`
          : `Delete ${{o.noun.toLowerCase()}} ${{row.name}}`,
      off ? off.lines : [`delete ${{path}}`]),
  }});
  tr.append(el("td", {{ class: "end" }}, [edit, del]));
  return [tr, editrow];
}}

// Every section of every view stands in the same two columns: what it is called
// on the left, what it holds on the right. The markup is a stack — a heading,
// then the panel or the list that belongs to it — so this runs once over it and
// says which element is a label in the margin and which content keeps the
// content edge. Doing it here rather than in the markup means a section added
// later is in the same two columns without anyone having to remember.
function spreadify() {{
  const panes = [
    ...document.querySelectorAll('[id^="view-"]'),
    ...document.querySelectorAll(".tabpane"),
  ];
  for (const pane of panes) {{
    let inset = false, first = true;
    for (const node of [...pane.children]) {{
      if (node.classList.contains("tabpane")) continue;
      const head = node.querySelector(":scope > h3");
      // A panel that is about to change something keeps its own frame: it is
      // the one surface on a page that is not a reading of the configuration.
      if (node.classList.contains("addpanel") || node.classList.contains("cards")) {{
        if (inset) node.classList.add("inset");
        continue;
      }}
      // A heading with its controls, and then the list it names: the list is a
      // sibling, so it is given the content edge rather than a wrapper.
      if (node.classList.contains("section")) {{
        markSpread(node, head, first, true);
        first = false; inset = true;
        continue;
      }}
      if (head) {{
        markSpread(node, head, first, false);
        first = false; inset = false;
        continue;
      }}
      // A box with no heading holds a mask, and a mask brings its own groups
      // and their margins. Framing it as well is a box inside a box.
      if (node.classList.contains("card")) node.classList.add("plain");
      if (inset) node.classList.add("inset");
    }}
  }}
}}

function markSpread(node, head, first, bar) {{
  node.classList.add("spread");
  if (first) node.classList.add("first");
  if (node.querySelector(":scope > .margin")) return;
  const m = el("div", {{ class: "margin" }});
  if (head) {{ node.insertBefore(m, head); m.append(head); }}
  else node.prepend(m);
  // What is left of a heading row — a picker, a New button — is one line of
  // controls, not one control per row. Without this the content column stacks
  // them and a button ends up as wide as the page. Only a heading row: a
  // section's body is a stack, and laying it out as a line puts a mask beside
  // its own explanation.
  if (!bar) return;
  const rest = [...node.children].filter((c) => c !== m);
  if (!rest.length) return;
  const line = el("div", {{ class: "sectionbar" }});
  for (const c of rest) line.append(c);
  node.append(line);
}}

// A completed read with no parent is unavailable, not still loading. Retire
// the previous parent's entire disclosure so a stale closure can never create
// a child under an object that disappeared. The list supplies visible guidance.
function unavailableCreation(o, reason) {{
  const trigger = o.toggleId && $(o.toggleId);
  const panelId = o.addId || (trigger && trigger.getAttribute("aria-controls"));
  const box = panelId && $(panelId);
  if (box) {{
    if (box.contains(document.activeElement) && o.parentFocusId) $(o.parentFocusId)?.focus();
    box.classList.add("hidden");
    box.textContent = "";
    box.onkeydown = null;
    box.removeAttribute("role");
    box.removeAttribute("aria-label");
    dirty.delete(panelId);
  }}
  if (!trigger) return;
  trigger.disabled = true;
  trigger.onclick = null;
  trigger.textContent = o.toggleLabel || "New";
  trigger.title = reason;
  trigger.removeAttribute("data-config-loading");
  trigger.removeAttribute("aria-busy");
  trigger.removeAttribute("aria-controls");
  trigger.removeAttribute("aria-expanded");
  const previous = trigger.dataset.creationDescription;
  const descriptions = (trigger.getAttribute("aria-describedby") || "").split(/\s+/)
    .filter((id) => id && id !== previous && id !== "write-boundary");
  if (o.listId && !descriptions.includes(o.listId)) descriptions.push(o.listId);
  if (descriptions.length) trigger.setAttribute("aria-describedby", descriptions.join(" "));
  else trigger.removeAttribute("aria-describedby");
  trigger.dataset.creationDescription = o.listId || "";
  trigger.dataset.creationUnavailable = reason;
  // This prerequisite now owns the disabled state; a later permission change
  // must not resurrect a gateWrites snapshot from the previous parent.
  delete trigger.dataset.writeGated;
  gateWrites();
}}

// `o` carries listId, addId?, toggleId?, unavailable?, parentFocusId?, refreshDraft?, noun,
// fields, path(name), rows, badge?, nameHint and empty.
// An empty list says what is missing, why that matters, and offers the way to
// fix it where the operator is already looking. The action is the page's own
// creation control pressed on their behalf — one creation path, two doors — so
// it is offered only while that control is, and it inherits the same write
// gate by starting with the same verb.
function emptyState(o) {{
  const box = el("div", {{ class: "emptystate" }}, [el("p", {{ class: "empty", text: o.text }})]);
  if (o.hint) box.append(el("p", {{ class: "emptyhint", text: o.hint }}));
  const trigger = o.toggleId && $(o.toggleId);
  if (trigger && o.action) {{
    box.append(el("button", {{
      class: "btn", type: "button", text: o.action,
      onclick: () => {{
        const t = $(o.toggleId);
        if (!t || t.disabled) return;
        const panelId = t.getAttribute("aria-controls");
        if (t.getAttribute("aria-expanded") !== "true") t.click();
        const panel = panelId && $(panelId);
        if (panel) {{
          panel.scrollIntoView({{ block: "nearest" }});
          panel.querySelector("input,select,textarea,button")?.focus();
        }}
      }},
    }}));
  }}
  return box;
}}

// Filter a long board by what is written on it. Local, immediate and never
// stored: the rows are already on the page, so this hides the ones that do not
// mention the text and says how many are left.
function tableFilter(tbody, noun, total) {{
  const input = el("input", {{
    type: "search", placeholder: "Filter " + noun + "s", autocomplete: "off",
    "aria-label": "Filter " + noun + "s",
  }});
  const tally = el("span", {{ class: "hint", text: total + " " + noun + "s" }});
  tally.setAttribute("role", "status");
  input.oninput = () => {{
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    for (const tr of tbody.children) {{
      const hit = !q || tr.textContent.toLowerCase().includes(q);
      tr.classList.toggle("hidden", !hit);
      if (hit) shown++;
    }}
    tally.textContent = q ? shown + " of " + total + " " + noun + "s" : total + " " + noun + "s";
  }};
  return el("div", {{ class: "tblfilter" }}, [input, tally]);
}}

function renderObjects(list) {{
  const o = {{ ...list, rows: list.rows.map((row) => readFields(list.fields, row)) }};
  if (!configReadable && !o.rows.length) {{
    const panel = o.addId && $(o.addId);
    if (!panel || !keepForm(panel, o.path("<n>"), panel.dataset.typed))
      unavailableCreation(o, "Read the configuration successfully before creating an object.");
    return unreadable(o.listId);
  }}
  const host = $(o.listId);
  // The editors in use move into the new list, with the cursor.
  const cursor = host.contains(document.activeElement) ? document.activeElement : null;
  o.open = new Map();
  for (const row of o.rows) {{
    const path = o.path(row.name);
    const editor = [...host.querySelectorAll("tr.editrow")]
      .find((tr) => tr.dataset.form === target + " " + path);
    if (editor && keepForm(editor, path, editor.dataset.typed))
      o.open.set(path, {{ parts: [...editor.firstElementChild.childNodes], typed: editor.dataset.typed || "" }});
  }}
  host.textContent = "";
  if (!o.rows.length) {{
    host.append(emptyState({{
      text: o.empty || ("No " + o.noun.toLowerCase() + " configured."),
      hint: o.emptyHint,
      // Only where creation is on offer: a list whose parent is missing
      // explains that on its disabled control instead.
      action: o.addId && !o.unavailable ? (o.emptyAction || ("Add " + o.noun.toLowerCase())) : "",
      toggleId: o.toggleId,
    }}));
  }} else {{
    const cols = objectColumns(o);
    const span = (o.badge ? 1 : 0) + 1 + (o.live ? 1 : 0) + cols.length + 1;
    const head = el("tr", {{}});
    if (o.badge) head.append(el("th", {{}}));
    head.append(el("th", {{ text: o.noun }}));
    // What the appliance observes about this object right now, beside what it
    // is configured to be: a board that only lists settings cannot say whether
    // the thing they describe is there.
    if (o.live) head.append(el("th", {{ text: o.live.head, title: o.live.title || "" }}));
    for (const f of cols) head.append(el("th", {{ text: f[1] }}));
    head.append(el("th", {{}}));
    const tbody = el("tbody", {{}});
    for (const row of o.rows) for (const tr of objectCard(o, row, cols, span)) tbody.append(tr);
    host.append(el("div", {{ class: "tblwrap" }}, [
      el("table", {{ class: "otbl" }}, [el("thead", {{}}, [head]), tbody]),
    ]));
    if (cursor?.isConnected) cursor.focus({{ preventScroll: true }});
  }}

  if (o.addId) {{
    if (o.unavailable) unavailableCreation(o, o.unavailable);
    else renderAddPanel(o);
  }}
}}

// The panel that makes a new object. Split out because the firewall rules keep
// their own list — an ordered board with an action badge is not the same reading
// as a set of named objects — but must not keep their own *form*: a field the
// CLI has and this panel does not is a setting an operator cannot reach.
// A change an account may not make must not be offered to it. Called after
// every render, because the lists rebuild themselves constantly — and offering
// New, Edit, Delete and Stage to an account whose changes can never run is a
// console inviting work it will throw away.
function gateWrites() {{
  // React owns permissions and busy state for the migrated management views.
  if (typeof management !== "undefined") management.contextChanged();
  const reason = writeBlockReason();
  const notice = $("write-boundary");
  if (notice.textContent !== reason) notice.textContent = reason;
  notice.classList.toggle("hidden", !reason);
  const pill = $("permpill");
  const permissionLabel = target ? "peer · read-only"
    : permission === "read-only" ? "read-only" : "checking access";
  if (pill.textContent !== permissionLabel) pill.textContent = permissionLabel;
  pill.classList.toggle("hidden", !reason);
  // Target changes call this gate before awaiting a read. Keep observing late
  // async renders for peer views as well as read-only/unknown accounts.
  if (reason && !gateObserver) {{
    gateObserver = new MutationObserver(() => gateWrites());
    gateObserver.observe(document.body,
      {{ childList: true, subtree: true }});
  }} else if (!reason && gateObserver) {{
    gateObserver.disconnect(); gateObserver = null;
  }}
  if (!reason) {{
    // The permission was unknown and turned out to allow writes: lift exactly
    // the gates this function closed, and nothing another rule disabled.
    for (const b of document.querySelectorAll("main [data-write-gated], #editor [data-write-gated]")) {{
      b.disabled = false;
      b.title = b.dataset.writeGated;
      const descriptions = (b.getAttribute("aria-describedby") || "").split(/\s+/)
        .filter((id) => id && id !== "write-boundary");
      if (descriptions.length) b.setAttribute("aria-describedby", descriptions.join(" "));
      else b.removeAttribute("aria-describedby");
      delete b.dataset.writeGated;
    }}
    return;
  }}
  for (const b of document.querySelectorAll("main button, #editor button, #defaultpolicy")) {{
    if ((b.id === "defaultpolicy" || /^(edit|delete|new|add|stage|apply|validate|generate|lift|capture|roll|disconnect)/i
        .test(b.textContent.trim())) && (!b.disabled || b.hasAttribute("data-write-gated"))) {{
      if (!b.hasAttribute("data-write-gated")) b.dataset.writeGated = b.title;
      b.disabled = true;
      b.title = reason;
      const descriptions = (b.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
      if (!descriptions.includes("write-boundary")) descriptions.push("write-boundary");
      b.setAttribute("aria-describedby", descriptions.join(" "));
    }}
  }}
}}

function renderAddPanel(o) {{
  // Rebuilt each refresh so its selects carry the vocabulary as it is now, not
  // as it was when the page loaded.
  const box = $(o.addId);
  if (keepForm(box, o.path("<n>"), box.dataset.typed)) return;
  box.textContent = "";
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", o.toggleLabel || "New " + o.noun.toLowerCase());
  const dismiss = () => {{
    box.classList.add("hidden");
    const trigger = o.toggleId && $(o.toggleId);
    if (trigger) {{
      trigger.textContent = o.toggleLabel || "New";
      trigger.setAttribute("aria-expanded", "false");
      trigger.focus();
    }}
  }};
  // A drawer can cover its toolbar toggle. Its own Cancel and Escape remain
  // reachable; closing retains the unstaged values and never changes a batch.
  box.onkeydown = (event) => {{
    if (event.key === "Escape" && !event.defaultPrevented) {{
      event.preventDefault(); event.stopPropagation(); dismiss();
    }}
  }};
  maskHost(box);
  fieldPath = o.path("<n>");
  // Object identifiers are not all names: route prefixes, neighbor addresses
  // and ordered policy sequences must say which format they expect.
  const nameLabel = o.nameLabel || "Name";
  const name = el("input", {{ placeholder: o.nameHint ? "e.g. " + o.nameHint : "",
    type: o.nameBounds ? "number" : "text" }});
  if (o.nameBounds) {{
    name.min = String(o.nameBounds[0]); name.max = String(o.nameBounds[1]);
    name.inputMode = "numeric";
  }}
  const {{ grid, widgets, more, validate }} = fieldGrid(
    o.fields, null, o.required, defaultShape(o.fields, o.form, o.required, true));
  // The name leads the mask rather than standing above it: it is the first
  // thing asked for, not a separate step before the form starts.
  const nameHint = el("span", {{ class: "hint", text: o.nameHelp || "" }});
  const nameBox = el("label", {{ class: "field w-m" }}, [el("span", {{ text: nameLabel }}), name, nameHint]);
  const validateName = bindField(["name", nameLabel], name, nameHint, nameLabel, true);
  grid.firstElementChild.prepend(nameBox);
  box.append(grid);
  const err = el("p", {{ class: "err formerr" }});
  const add = el("button", {{
    class: "btn primary", text: "Add",
    onclick: () => {{
      const n = name.value.trim();
      if (!validateName()) {{ err.textContent = "Set a valid " + nameLabel.toLowerCase() + "."; name.focus(); return; }}
      err.textContent = "";
      if (!validate()) return;
      const lines = fieldLines(o.fields, widgets, o.path(n), null);
      // A name on its own is not an object. The appliance stores settings, so a
      // path with no leaf under it is a path it does not know — `set nat source
      // web` is answered with "unknown set path" and the whole grammar. Asking
      // here, by name, beats sending a command that cannot succeed.
      if (!lines.length && !o.allowBare) {{
        err.textContent = o.required
          ? "Set " + fieldLabel(o.fields, o.required) + " — a " +
            o.noun.toLowerCase() + " with no settings is not one the appliance keeps."
          : "Fill in at least one setting: a name on its own is not a " +
            o.noun.toLowerCase() + " the appliance can keep.";
        return;
      }}
      // The one setting that makes this object mean anything. Without it the
      // command is accepted and the object is inert, which is worse than a
      // refusal because nothing says so.
      if (o.required && !lines.some((l) => l.includes(" " + o.required + " "))) {{
        err.textContent = "Set " + fieldLabel(o.fields, o.required) + ": without it the " +
          o.noun.toLowerCase() + " does nothing.";
        return;
      }}
      err.textContent = "";
      // Only the objects the appliance accepts bare get the bare command; for
      // everything else `lines` is non-empty by the check above.
      const body = lines.length ? lines : [`set ${{o.path(n)}}`];
      stage(`${{o.noun}} ${{n}}`, (o.prelude ? o.prelude(n) : []).concat(body));
      dismiss();
      // Rebuild the section so the thing just staged can be chosen by the next
      // one: creating a permission group and then an account in it is one piece
      // of work, and a form built before the group existed cannot offer it.
      if (o.refreshDraft) o.refreshDraft();
      else refresh();
    }},
  }});
  const cancel = el("button", {{ class: "btn", type: "button", text: "Cancel", onclick: dismiss }});
  const foot = el("div", {{ class: "maskfoot" }}, [add, cancel]);
  if (more) foot.append(more);
  box.append(foot, err);
  // The form owner also owns its disclosure. A hand-maintained startup list
  // left valid, rendered forms (including update channels and AAA) unreachable.
  // Rebinding onclick is idempotent and preserves the drawer's current state.
  const trigger = o.toggleId && $(o.toggleId);
  if (trigger) {{
    wireToggle(o.toggleId, o.addId, o.toggleLabel || "New");
    // Only this form's loading/prerequisite gates may be lifted. Permissions
    // are reapplied after every rebind, including a newly named parent.
    if (trigger.hasAttribute("data-config-loading") || trigger.hasAttribute("data-creation-unavailable")) {{
      trigger.removeAttribute("data-config-loading");
      trigger.removeAttribute("aria-busy");
      trigger.removeAttribute("data-creation-unavailable");
      const explanation = trigger.dataset.creationDescription;
      const descriptions = (trigger.getAttribute("aria-describedby") || "").split(/\s+/)
        .filter((id) => id && id !== explanation);
      if (descriptions.length) trigger.setAttribute("aria-describedby", descriptions.join(" "));
      else trigger.removeAttribute("aria-describedby");
      delete trigger.dataset.creationDescription;
      trigger.title = "";
      trigger.disabled = false;
    }}
    gateWrites();
  }}
}}

// The human name of a field, for a message about it. A message that names the
// key (`remote-as`) reads like a parser talking; the label is what is on screen.
function fieldLabel(fields, key) {{
  const hit = fields.find((f) => f[0] === key);
  return hit ? hit[1].toLowerCase() : key;
}}

// A section is a form until it also shows what the appliance is doing with it.
// One helper, so every live-state pane reports a failure the same way instead of
// leaving the previous answer on screen looking current.
async function showInto(boxId, path) {{
  const box = $(boxId);
  if (!box) return;
  // Which command produced this. Without it, seven protocol panes that all say
  // the same thing when the routing daemon is down are indistinguishable — and
  // an operator cannot tell "IS-IS has no adjacencies" from "nobody asked".
  //
  // It is set as the caption of the pane, in the margin beside its heading,
  // because that is where every other label on the page stands. Where there is
  // no margin — a pane on its own — it keeps its old place above the output.
  const section = box.closest(".spread");
  const margin = section && section.querySelector(":scope > .margin");
  let cap = (margin || box.parentNode).querySelector('[data-for="' + boxId + '"]');
  if (!cap) {{
    cap = el("code", {{ class: "cmd", "data-for": boxId }});
    if (margin) margin.append(cap);
    else box.parentNode.insertBefore(cap, box);
  }}
  cap.textContent = "show " + path.replace("/api/v1/show/", "").split("/").join(" ");
  const generation = box.sourceGeneration = (box.sourceGeneration || 0) + 1;
  const previous = box.parentNode.querySelector('[data-diagnostic-for="' + boxId + '"]');
  if (previous) previous.remove();
  box.classList.remove("hidden");
  box.setAttribute("aria-busy", "true");
  box.textContent = "…";
  try {{
    const output = await text(path);
    if (box.sourceGeneration !== generation) return;
    box.textContent = output.trimEnd() || "(nothing to show)";
  }} catch (e) {{
    if (box.sourceGeneration !== generation) return;
    box.textContent = "";
    box.classList.add("hidden");
    // Reuse the dashboard's unavailable/technical-details presentation. A
    // failed command is not an empty protocol table or a healthy zero.
    const retry = el("button", {{ class: "btn", type: "button", text: "Retry",
      "aria-label": "Retry " + cap.textContent, onclick: () => showInto(boxId, path) }});
    const details = el("details", {{}}, [el("summary", {{ text: "Technical details" }}),
      el("pre", {{ class: "out source-error", text: explain(String(e.message || e)) }})]);
    box.after(el("div", {{ class: "source-notice", "data-diagnostic-for": boxId }}, [
      el("p", {{ text: "Status unavailable", role: "status" }}),
      el("span", {{ text: "This command did not return live state. " }}), retry, details,
    ]));
  }} finally {{
    if (box.sourceGeneration === generation) box.setAttribute("aria-busy", "false");
  }}
}}

// A failure an operator can act on. The appliance's own words are kept, because
// they are what a bug report needs — but the common ones get the sentence that
// says what to do about them first.
function explain(message) {{
  if (/running wren|No such file or directory|Connection refused|connect/i.test(message)) {{
    return "The routing daemon is not running on this appliance, so no protocol " +
           "has any state to report. Configuring a protocol and committing is " +
           "what starts it.\n\n" + message;
  }}
  return message;
}}

function wireToggle(buttonId, panelId, label) {{
  $(buttonId).setAttribute("aria-controls", panelId);
  $(buttonId).setAttribute("aria-expanded", String(!$(panelId).classList.contains("hidden")));
  $(buttonId).onclick = () => {{
    const panel = $(panelId);
    panel.classList.toggle("hidden");
    const open = !panel.classList.contains("hidden");
    $(buttonId).textContent = open ? "Cancel" : label;
    $(buttonId).setAttribute("aria-expanded", String(open));
    if (open) panel.querySelector("input,select,textarea,button")?.focus();
  }};
}}

// The running configuration, read the way the appliance writes it.
//
// `show configuration` is a brace document, and its shape is the whole grammar:
// a line ending in an opening brace starts a block whose words are part of
// the path, a closing brace ends it, and any other line is a leaf whose **first token is the setting
// and whose rest is the value**. That is the same rule `flatten_config` applies
// on the appliance — this is its mirror, and it is why a description with
// spaces and a named block header (`zone wan`, brace and all) both fall out
// without either being a special case.
//
// Every mask on the page is built from what this returns, so when it was
// missing the console showed a fresh-looking appliance with nothing configured
// on it, whatever the box actually held.
function parseConfig(doc) {{
  const out = [];
  const stack = [];   // the words of every open block, outermost first
  const filled = [];  // whether each open block has anything inside it
  for (const raw of (doc || "").split("\n")) {{
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (line === "}}") {{
      const closed = stack.pop();
      const had = filled.pop();
      // An object that takes every default is written as an empty block. With
      // no leaf to stand for it, every list built from `entriesUnder` reports
      // it as absent — so a collector just applied reads as "none configured",
      // inviting the operator to add it a second time.
      if (closed && !had && stack.length) {{
        const node = [].concat(...stack, closed);
        out.push({{ path: node.concat("_present"), node: node.join(" "), value: "" }});
      }}
      if (filled.length) filled[filled.length - 1] = true;
      continue;
    }}
    if (line.endsWith("{{")) {{
      stack.push(line.slice(0, -1).trim().split(/\s+/));
      filled.push(false);
      continue;
    }}
    // A leaf outside every block cannot be addressed by a `set` path, and the
    // appliance does not emit one either.
    if (!stack.length) continue;
    filled[filled.length - 1] = true;
    const node = [].concat(...stack);
    const words = line.split(/\s+/);
    let value = isUpdateSigningKey(words[0], node.join(" "))
      ? line.slice(words[0].length).trimStart() : words.slice(1).join(" ");
    // The release-key renderer quotes filenames/PEM as one CLI token. Decode
    // only this owned variant; do not reinterpret other protocols' values.
    if (isUpdateSigningKey(words[0], node.join(" ")) && value.startsWith('"')) {{
      value = JSON.parse(value);
      if (typeof value !== "string") throw new Error("Invalid update public-key representation");
    }}
    out.push({{
      path: node.concat(words[0]),
      node: node.join(" "),
      value,
    }});
  }}
  return out;
}}

// Every configuration-driven view is built from this. When it fails, saying so
// is the whole job: returning an empty list silently renders every mask on the
// page as "nothing configured", which is indistinguishable from a fresh
// appliance and sends an operator looking for a problem that is not there.
// The last configuration read. A field that offers a choice — which zone, which
// interface to enslave — has to know what exists, and asking again per field
// would be a request per widget.
let lastLeaves = [];

let configReadable = true;

async function leaves() {{
  try {{
    const out = parseConfig(await text("/api/v1/show/configuration"));
    lastLeaves = out;
    configReadable = true;
    banner("");
    return out;
  }} catch (e) {{
    // A failed read must not throw away what we already knew. Rendering the
    // page as if the appliance were empty is the worst of both worlds: the
    // operator sees "nothing is configured" about a box that is fully
    // configured, and every mask, list and picker goes blank at once. The last
    // good reading stays on screen, and the banner says it is stale.
    configReadable = false;
    banner((lastLeaves.length ? "Showing the configuration as it was last read: "
                              : "Could not read the configuration: ") +
           (e.message || e) +
           (lastLeaves.length ? " — this may be out of date." : " — nothing could be read."));
    return lastLeaves;
  }}
}}

// Put that sentence where the settings would have been.
function unreadable(box) {{
  const host = $(box);
  if (!host) return true;
  host.textContent = "";
  host.append(el("p", {{ class: "err", text:
    "The configuration could not be read, so this cannot be shown. " +
    "Press the refresh control in the bar once the appliance answers again." }}));
  return true;
}}

// The one place the console admits something went wrong at the top of the page,
// rather than leaving a blank panel to be interpreted.
function banner(message, kind) {{
  const bar = $("banner");
  if (!bar) return;
  bar.textContent = message;
  bar.className = (kind === "note" ? "note" : "err") + (message ? "" : " hidden");
}}

// ---- zones ---------------------------------------------------------------

const POSTURE = [
  // Not posture, but the first thing to know about a zone: whether it is a set
  // of links or the appliance itself.
  ["local", "This is the appliance", ["", "true", "false"]],
  ["default-action", "Default action", ["", "accept", "drop", "reject"]],
  ["stateful", "Stateful", ["", "true", "false"]],
  ["block-icmp", "Block ICMP", ["", "true", "false"]],
  ["log", "Log", ["", "true", "false"]],
  ["source-validation", "Source validation", ["", "disable", "loose", "strict"]],
  // Country blocking and a manual block are posture, not rules: they are
  // decided before any rule is consulted, which is why they belong on the
  // zone rather than in a list of thousands of prefixes.
  // Both are repeatable. Countries take the whole list in one command;
  // a blocked source takes one command each, and a comma in it is a refusal.
  ["geoip-block", "Block countries", null, "list"],
  ["block", "Block sources", null, "each"],
  ["description", "Description"],
];

// The global block is the same posture minus the two settings that only mean
// something about a zone — whether that zone *is* the appliance, and the label
// somebody gave it — plus the one a zone cannot have: what happens to a packet
// the data plane cannot parse at all.
//
// Sharing the zone's table wholesale offered `local` and `description` here,
// and `set firewall global local true` is a path the appliance does not have.
// One touch of that field put a command in the batch that could only be
// refused — and a refusal is the whole batch's, so the changes staged beside it
// could not be applied either, until the operator worked out which of them was
// to blame. A console must not offer a setting the CLI has no home for.
const ZONE_ONLY = ["local", "description"];
const GLOBAL_POSTURE = POSTURE.filter((f) => !ZONE_ONLY.includes(f[0])).concat([
  ["fail-closed", "Drop unparseable packets", ["", "true", "false"]],
]);

const CONNTRACK_TIMEOUTS = [
  ["tcp-syn", "TCP handshake (s)"],
  ["tcp-established", "TCP established (s)"],
  ["tcp-closing", "TCP closing (s)"],
  ["udp", "UDP request (s)"],
  ["udp-stream", "UDP stream (s)"],
  ["icmp", "ICMP echo (s)"],
];

async function refreshZones() {{
  const ls = await leaves();
  const globals = fieldsOf(ls, "firewall global");
  settingsPanel("globalform", GLOBAL_POSTURE, globals, "firewall global", "Global firewall posture",
                FORMS.posture);
  settingsPanel("conntrackform", CONNTRACK_TIMEOUTS, fieldsOf(ls, "firewall global conntrack"),
    "firewall global conntrack", "Connection timeouts");

  // A zone exists because an interface names it, so the list is the zones in
  // use — not only the ones that happen to carry an override.
  const overrides = new Map(entriesUnder(ls, ["firewall", "zone"]).map((z) => [z.name, z]));
  for (const name of zoneNames(ls)) {{
    if (!overrides.has(name)) overrides.set(name, {{ name }});
  }}
  renderObjects({{
    listId: "zonelist", noun: "Zone", fields: POSTURE,
    // A zone had to be brought into being by naming it on an interface, which
    // is backwards for the one object the whole firewall is addressed by: rules
    // say `from wan`, so `wan` has to be creatable before anything can point at
    // it. `default-action` is required because a zone with no posture is the
    // one thing a firewall should never be talked into.
    form: FORMS.zone, required: "default-action",
    toggleId: "togglezone", toggleLabel: "New zone", addId: "addzonepanel",
    path: (n) => `firewall zone ${{n}}`,
    rows: [...overrides.values()].sort((a, b) => a.name.localeCompare(b.name)),
    badge: (r) => ({{ text: r["default-action"] || "inherits", cls: r["default-action"] || "" }}),
    empty: "No zones yet — create one, then give an interface its name.",
  }});
}}

// ---- NAT -----------------------------------------------------------------

// `source` and `translation` were never settings — the appliance answers them
// with "unknown set path", so filling either one failed the whole apply.
const SNAT = [
  ["zone", "Zone"], ["description", "Description"],
  // Deterministic CGNAT: how many ports each inside address gets, and where
  // the first block starts. Both are figures the appliance bounds and one of
  // them has a constant behind it, so both are stepped rather than typed.
  ["#", "Carrier-grade NAT"],
  ["cgnat-block-size", "Ports per host"],
  ["cgnat-base-port", "First port"],
  ["#", "Whether it is on"],
  ["disabled", "Disabled", ["", "true", "false"]],
];
const DNAT = [
  ["zone", "Zone"], ["proto", "Protocol", ["", "tcp", "udp"]],
  // The port the outside world knocks on, and the machine inside that answers.
  // The second offers this box's DHCP reservations — see [`reservedHosts`] for
  // why a lease is deliberately not among them.
  ["port", "Port"], ["to", "To"],
  ["description", "Description"],
  // Without it, a host inside reaching the public address of a service that is
  // also inside gets no answer — the reply crosses back by a different path
  // than it left. Turning it on is the whole fix, so it belongs on the rule.
  ["hairpin", "Hairpin", ["", "true", "false"]],
  ["disabled", "Disabled", ["", "true", "false"]],
];

async function refreshNat() {{
  await showInto("natshow", "/api/v1/show/nat");

  const ls = await leaves();
  settingsPanel("nat64form", NAT64, fieldsOf(ls, "nat nat64"), "nat nat64", "NAT64");
  renderObjects({{
    listId: "nptlist", required: "internal", toggleId: "togglenpt",
    toggleLabel: "New translation", addId: "addnptpanel", noun: "Translation",
    fields: NPT66, nameHint: "uplink",
    path: (n) => `nat npt66 ${{n}}`,
    rows: entriesUnder(ls, ["nat", "npt66"]),
    badge: (r) => (r.internal && r.external)
      ? {{ text: r.internal + " → " + r.external }}
      : {{ text: "incomplete", cls: "warn" }},
    empty: "No prefix translations configured.",
  }});
  renderObjects({{
    listId: "snatlist", form: FORMS.natSource, required: "zone", toggleId: "togglesnat", toggleLabel: "New source rule", addId: "addsnatpanel", noun: "Source rule",
    fields: SNAT, nameHint: "wan-masq",
    path: (n) => `nat source ${{n}}`,
    rows: entriesUnder(ls, ["nat", "source"]),
    badge: (r) => ({{ text: r["cgnat-block-size"] ? "cgnat" : "masquerade" }}),
    empty: "No source NAT configured.",
    emptyHint: "Private addresses reach the internet only through a source NAT rule on the outside zone.",
    emptyAction: "Add a source rule",
  }});
  renderObjects({{
    listId: "dnatlist", form: FORMS.natDest, required: "to", toggleId: "toggleddnat", toggleLabel: "New port forward", addId: "adddnatpanel", noun: "Port forward",
    fields: DNAT, nameHint: "web",
    path: (n) => `nat destination ${{n}}`,
    rows: entriesUnder(ls, ["nat", "destination"]),
    badge: (r) => r.port ? {{ text: (r.proto || "tcp") + "/" + r.port }}
                         : {{ text: "incomplete", cls: "warn" }},
    empty: "No port forwards configured.",
    emptyHint: "Publishes one inside service on the outside address; it also needs a firewall rule that admits it.",
    emptyAction: "Add a port forward",
  }});
}}

// ---- Redistribution ------------------------------------------------------

// Every route source the routing daemon knows — `protocol_from_name` in wren,
// name for name. Offering three of the eight made `redistribute kernel`
// unreachable from the console although the CLI takes it, which is how a real
// configuration turned out to be writable in one place and not the other.
const REDIST_SOURCES = [
  "connected", "static", "kernel", "rip", "ospf", "isis", "babel", "bgp",
];
// A protocol does not redistribute itself.
const redist = (own) =>
  ["redistribute", "Redistribute", REDIST_SOURCES.filter((s) => s !== own), "list"];

// ---- BGP -----------------------------------------------------------------

const BGP_GLOBAL = [
  ["#", "This router"],
  ["local-as", "Local AS"], ["router-id", "Router ID"],
  ["#", "What it advertises"],
  ["network", "Networks", null, "list"],
  redist("bgp"),
  // Lists, and declared as such: the appliance *appends* each of these, so a
  // field that wrote one value at a time left the community an operator had
  // just removed still tagged on every route this box originates. `list` is
  // also what puts the well-known ones on the page as chips.
  ["#", "What it tags its own routes with"],
  ["community", "Communities", null, "list"],
  ["large-community", "Large communities", null, "list"],
  ["ext-community", "Extended communities", null, "list"],
  ["#", "How it behaves"],
  ["hold-time", "Hold time"], ["cluster-id", "Cluster ID"],
  // A3. The per-neighbour `flowspec` switch further down only negotiates the
  // address family — it learns the rules. This is what acts on them, and it is
  // separate because letting a peer drop traffic here is a different decision
  // from agreeing to hear about it.
  ["flowspec-enforce", "Enforce FlowSpec", ["", "true", "false"]],
  ["flowspec-min-prefix", "FlowSpec prefix floor"],
  // A count of equal-cost paths, not a yes/no — offering true/false made ECMP
  // unconfigurable and the refusal took the rest of the batch with it.
  ["multipath", "Multipath"],
  ["ebgp-require-policy", "Require policy", ["", "true", "false"]],
  ["fast-external-failover", "End session on link failure", ["", "true", "false"]],
  // A confederation is one AS to the outside and several inside it, which is how
  // a large network runs iBGP without a full mesh or a reflector.
  //
  // These and the RPKI settings below write under `protocols bgp` like
  // everything above them — `confederation id` and `rpki rtr` are the commands
  // they already are. They were three masks with three Stage buttons on one
  // screen, and nothing on it said which button committed which half.
  ["#", "Confederation"],
  ["confederation id", "Confederation AS"],
  ["confederation member", "Member ASes", null, "list"],
  // Origin validation. Without an RTR server there is still the local table of
  // authorisations further down the page, which is why both are here.
  ["#", "Origin validation"],
  ["rpki rtr", "RTR server"], ["rpki rtr-refresh", "Refresh"],
  ["rpki reject-invalid", "Reject invalid", ["", "true", "false"]],
];
const BGP_NEIGHBOR = [
  ["#", "The session"],
  ["remote-as", "Remote AS"], ["description", "Description"],
  ["local-as", "Local AS"],
  ["update-source", "Source address"],
  ["ebgp-multihop", "Multihop TTL"],
  ["passive", "Passive", ["", "true", "false"]],
  ["shutdown", "Administratively down", ["", "true", "false"]],
  ["hold-time", "Hold time (s)"],
  ["#", "What it carries"],
  ["evpn", "EVPN", ["", "true", "false"]],
  ["link-state", "Link state", ["", "true", "false"]],
  ["flowspec", "FlowSpec", ["", "true", "false"]],
  ["srpolicy", "SR policy", ["", "true", "false"]],
  ["extended-nexthop", "Extended next hop", ["", "true", "false"]],
  ["add-path", "Add-path", ["", "off", "receive", "send", "both"]],
  ["default-originate", "Originate default", ["", "true", "false"]],
  ["route-reflector-client", "RR client", ["", "true", "false"]],
  ["max-prefix", "Max prefix"],
  ["#", "What policy it is under"],
  ["import", "Inbound route map"], ["export", "Outbound route map"],
  ["role", "Role", ["", "provider", "customer", "peer", "rs-server", "rs-client"]],
  ["#", "Trust and liveness"],
  ["password", "Password"],
  ["ao-key", "TCP-AO key"], ["ao-key-id", "TCP-AO key id"],
  // The unit is on the box, so the label stops saying it: "GTSM hops" beside a
  // figure already marked `hops` is the same word twice.
  ["ttl-security", "GTSM (hops)"],
  ["bfd", "BFD", ["", "true", "false"]],
  ["bfd-auth-type", "BFD authentication",
    ["", "simple", "keyed-md5", "meticulous-md5", "keyed-sha1", "meticulous-sha1"]],
  ["bfd-auth-key-id", "BFD key id"], ["bfd-auth-key", "BFD key"],
  // Unset is an answer of its own: the routing daemon decides from the session.
  ["bfd-multihop", "BFD over several hops", ["", "true", "false"]],
  ["bfd-min-ttl", "BFD minimum TTL"],
];
const BGP_AGGREGATE = [["summary-only", "Suppress more specifics", ["", "true", "false"]]];
const BGP_ROA = [["origin-as", "Origin AS"], ["max-length", "Maximum length"]];


// ---- IPsec ---------------------------------------------------------------

const IPSEC = [
  ["#", "The two ends"],
  ["local", "Local address"], ["remote", "Remote address"],
  ["#", "What goes through it"],
  // Bound to a link, the routing table decides and the subnets may be left
  // empty; unbound, they are the tunnel's whole reach.
  ["vti", "Bind to interface (route-based)"],
  ["local-subnet", "Local subnet"], ["remote-subnet", "Remote subnet"],
  ["#", "How it comes up"],
  ["psk", "Pre-shared key"], ["ike-version", "IKE", ["", "1", "2"]],
  ["start-action", "Start", ["", "start", "trap", "none"]],
  ["#", "What the two ends agree on"],
  // A peer that will not negotiate the appliance's defaults needs these, and
  // without them the tunnel is a support call rather than a setting.
  ["ike-proposal", "IKE proposal"], ["esp-proposal", "ESP proposal"],
  ["local-id", "Local identity"], ["remote-id", "Remote identity"],
];

async function refreshIpsec() {{
  // A missing/slow daemon must not prevent correcting its configuration or
  // leave an enabled New button opening an empty drawer. Render configuration
  // first; the independent diagnostic retains its own pending/error owner.
  renderObjects({{
    listId: "ipseclist", form: FORMS.ipsec, required: "remote", toggleId: "toggleipsec", toggleLabel: "New tunnel", addId: "addipsecpanel", noun: "Tunnel",
    fields: IPSEC, nameHint: "branch-office",
    path: (n) => `vpn ipsec ${{n}}`,
    rows: entriesUnder(await leaves(), ["vpn", "ipsec"]),
    badge: (r) => (r.local && r.remote) ? {{ text: "ike" + (r["ike-version"] || "2") }}
                                        : {{ text: "incomplete", cls: "warn" }},
    empty: "No IPsec tunnels configured.",
    emptyHint: "Needs the remote gateway, a secret or certificate, and the networks on both sides.",
  }});
  // showInto owns read pending/error/generation state. Its diagnostic is not
  // part of the form transaction, so it must not keep Validate/Apply busy.
  void showInto("ipsecshow", "/api/v1/show/vpn/ipsec");
}}

// ---- WireGuard -----------------------------------------------------------

const WG = [["listen-port", "Listen port"], ["private-key", "Private key"]];
const WG_PEER = [
  ["allowed-ips", "Allowed IPs", null, "list"], ["endpoint", "Endpoint"],
  // The pre-shared key is the second half of the same decision the private key
  // is, and the appliance mints both from the same word. Offering `generate`
  // beside one and not the other was the console making the optional layer of
  // post-quantum protection the one an operator has to produce by hand.
  ["keepalive", "Keepalive"], ["preshared-key", "Pre-shared key"],
];

async function refreshWireguard() {{
  const ls = await leaves();
  const tunnels = entriesUnder(ls, ["vpn", "wireguard"]);
  renderObjects({{
    listId: "wglist", form: FORMS.wireguard, required: "private-key",
    toggleId: "togglewg", toggleLabel: "New interface", addId: "addwgpanel", noun: "Interface",
    fields: WG, nameHint: "wg0",
    path: (n) => `vpn wireguard ${{n}}`,
    // `vpn wireguard wg0` is refused until `interface wg0 type wireguard`
    // exists. The console knows that, so it writes both rather than handing
    // the operator the appliance's refusal.
    prelude: (n) => [`set interface ${{n}} type wireguard`],
    rows: tunnels,
    badge: (r) => r["listen-port"] ? {{ text: ":" + r["listen-port"] }}
                                   : {{ text: "no port", cls: "warn" }},
    empty: "No WireGuard interfaces configured.",
    emptyHint: "One end of a tunnel: this appliance's key and port. Peers are added to it afterwards.",
  }});

  // Peers belong to an interface, so the interface is picked once in the
  // toolbar rather than repeated in every row.
  const sel = $("wgtunnel");
  const chosen = sel.value;
  sel.textContent = "";
  for (const t of tunnels) {{
    const o = el("option", {{ value: t.name, text: t.name }});
    if (t.name === chosen) o.setAttribute("selected", "selected");
    sel.append(o);
  }}
  const iface = sel.value || (tunnels[0] && tunnels[0].name) || "";
  // With no interface there is nothing to add a peer *to*: the panel used to
  // build `vpn wireguard undefined peer …`, a command the appliance can only
  // refuse. The control is disabled instead, and says why.
  renderObjects({{
    listId: "wgpeerlist", form: FORMS.wgPeer, required: "allowed-ips", toggleId: "togglewgpeer", toggleLabel: "New peer",
    addId: "addwgpeerpanel", unavailable: iface ? "" : "Add a WireGuard interface first.", parentFocusId: "wgtunnel", noun: "Peer",
    fields: WG_PEER, nameLabel: "Public key", nameHint: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    nameHelp: "Base64 WireGuard public key supplied by the peer; never its private key.",
    path: (n) => `vpn wireguard ${{iface}} peer ${{n}}`,
    rows: iface ? entriesUnder(ls, ["vpn", "wireguard", iface, "peer"]) : [],
    empty: iface ? "No peers on " + iface + "." : "Add an interface first.",
  }});
  await showInto("wgshow", "/api/v1/show/vpn");
}}

// ---- DHCP ----------------------------------------------------------------

const DHCP = [
  ["pool-offset", "Pool offset"], ["pool-size", "Pool size"],
  ["default-router", "Default router"], ["dns", "DNS", null, "list"],
  ["domain", "Domain"], ["lease-time", "Lease time"],
];
// A reservation is named, and the name is not the MAC — a machine can be
// replaced without the reservation losing what it was for.
const DHCP_MAPPING = [["mac", "MAC address"], ["ip", "Address"]];
// Router advertisements. The DHCPv6 pool is a block under them, and its three
// settings are ordinary two-word keys — `set … router-advert dhcp6-pool start`
// is the command, so nothing here has to know it is nested.
const RA = [
  ["#", "What it tells them"],
  ["prefix", "Prefix"], ["dns", "DNS", null, "list"],
  ["router-lifetime", "Router lifetime (s)"],
  ["#", "Where they get the rest"],
  ["managed", "Address from DHCPv6", ["", "true", "false"]],
  ["other-config", "Settings from DHCPv6", ["", "true", "false"]],
  ["dhcp6-pool start", "Pool start"], ["dhcp6-pool end", "Pool end"],
  ["dhcp6-pool lease-time", "Pool lease time"],
];

async function refreshDhcp() {{
  await showInto("dhcpshow", "/api/v1/show/dhcp/leases");

  const ls = await leaves();
  // A DHCP server is a block on an interface, not an object of its own, so the
  // rows are interfaces and the path carries the interface's name.
  const servers = new Map();
  const interfaces = new Set();
  for (const l of ls) {{
    if (l.path[0] !== "interface") continue;
    interfaces.add(l.path[1]);
    if (l.path[2] === "dhcp-server" && l.path.length >= 4) {{
      if (!servers.has(l.path[1])) servers.set(l.path[1], {{ name: l.path[1] }});
      servers.get(l.path[1])[l.path[3]] = l.value;
    }}
  }}

  const sel = $("dhcpiface");
  const chosen = sel.value;
  sel.textContent = "";
  for (const i of [...interfaces].sort()) {{
    if (servers.has(i)) continue;
    const o = el("option", {{ value: i, text: i }});
    if (i === chosen) o.setAttribute("selected", "selected");
    sel.append(o);
  }}

  renderObjects({{
    listId: "dhcplist", noun: "Server", fields: DHCP,
    path: (n) => `interface ${{n}} dhcp-server`,
    off: (r) => ({{ label: "Turn off",
                   lines: [`set interface ${{r.name}} dhcp-server disable`] }}),
    rows: [...servers.values()],
    badge: (r) => ({{ text: r["pool-size"] ? r["pool-size"] + " leases" : "default pool" }}),
    empty: "No DHCP servers configured.",
    emptyHint: "Hands the clients on a segment their address, gateway and name servers.",
  }});

  // Reservations belong to one server, so the interface is chosen first and the
  // rows are that server's — the same shape as a prefix list's rules.
  const withServer = [...servers.keys()].sort().map((name) => ({{ name }}));
  const on = chosenName("mapiface", null, withServer);
  fillPicker("mapiface", withServer, on);
  // With no server chosen the path has a hole in it, and `set interface
  // dhcp-server static-mapping printer mac …` is a command that can only be
  // refused — so there is nothing to press rather than something that fails.
  renderObjects({{
    listId: "maplist", required: "mac", toggleId: "togglemap", toggleLabel: "New",
    addId: "addmappanel", unavailable: on ? "" : "Enable a DHCP server first.", parentFocusId: "mapiface", noun: "Reservation",
    fields: DHCP_MAPPING, nameHint: "printer",
    path: (n) => `interface ${{on}} dhcp-server static-mapping ${{n}}`,
    rows: on ? entriesUnder(ls, ["interface", on, "dhcp-server", "static-mapping"]) : [],
    badge: (r) => r.ip ? {{ text: r.ip }} : {{ text: "no address", cls: "warn" }},
    empty: on ? "No reservations on " + on + "."
              : "No DHCP server to reserve an address on yet.",
  }});

  // Router advertisements are a block on an interface like the server is, so
  // the rows are the interfaces that have one.
  const ras = new Map();
  for (const l of ls) {{
    if (l.path[0] !== "interface" || l.path[2] !== "router-advert") continue;
    if (l.path.length < 4) continue;
    if (!ras.has(l.path[1])) ras.set(l.path[1], {{ name: l.path[1] }});
    ras.get(l.path[1])[l.path.slice(3).join(" ")] = l.value;
  }}
  fillPicker("raiface",
             [...interfaces].sort().filter((i) => !ras.has(i)).map((name) => ({{ name }})),
             $("raiface").value);
  renderObjects({{
    listId: "ralist", noun: "Advertisement", fields: RA,
    path: (n) => `interface ${{n}} router-advert`,
    off: (r) => ({{ label: "Turn off",
                   lines: [`set interface ${{r.name}} router-advert disable`] }}),
    rows: [...ras.values()],
    badge: (r) => r.prefix ? {{ text: r.prefix }}
                           : {{ text: "prefix from the interface" }},
    empty: "No interface advertises a router.",
  }});
}}

// ---- interfaces, routes, groups, services, identity ----------------------

// What each kind of link actually needs. Everything else about an interface can
// be decided later or never — and asking for all of it at once is why creating
// one felt like a questionnaire.

// What each kind of object needs before it is worth anything. Everything not
// listed is still there, one click away, under "More settings" — a form that
// asks for thirty things asks for nothing in particular, and the rest of these
// masks had the same problem the interface one did.
const FORMS = {{
  // The pair. Which fields exist depends on how the two members elect: a
  // witness address means nothing to a two-node pair, and heartbeat paths mean
  // nothing with a witness. Showing all sixteen at once made an operator read
  // both designs to configure one.
  ha: {{
    essential: ["mode", "enabled", "node", "sync-interface", "witness", "priority",
                "heartbeat-listen", "heartbeat-peer"],
    only: {{ key: "mode", map: {{
      witness: ["", "witness"],
      "heartbeat-listen": ["two-node"], "heartbeat-peer": ["two-node"],
      "peer-timeout-ms": ["two-node"], "startup-delay-ms": ["two-node"],
    }} }},
  }},
  haWitness: {{ essential: ["listen", "key", "member"] }},
  identity: {{ essential: ["hostname", "timezone"] }},
  fleet: {{ essential: ["controller-url", "node-id", "enrollment-token"] }},
  fabric: {{ essential: ["controller", "host-id", "ca-certificate", "client-certificate", "client-key"] }},
  posture: {{ essential: ["default-action", "stateful", "log", "block-icmp"] }},
  webConsole: {{ essential: ["enable", "port", "listen-address", "tls"] }},
  bgpNeighbour: {{ essential: ["remote-as", "description", "update-source"] }},
  ipsec: {{ essential: ["remote", "local", "local-subnet", "remote-subnet", "psk"] }},
  wireguard: {{ essential: ["private-key", "listen-port"] }},
  wgPeer: {{ essential: ["allowed-ips", "endpoint"] }},
  loadBalancer: {{ essential: ["zone", "vip", "port", "backend"] }},
  natSource: {{ essential: ["zone", "description"] }},
  zone: {{ essential: ["default-action", "block-icmp"] }},
  natDest: {{ essential: ["zone", "proto", "port", "to"] }},
  route: {{ essential: ["via", "dev"] }},
  uplink: {{ essential: ["priority", "gateway", "check target"] }},
  vrrp: {{ essential: ["interface", "vrid", "virtual-address"] }},
  cert: {{ essential: ["ca", "common-name", "usage"] }},
  ca: {{ essential: ["common-name", "organization"] }},
  user: {{ essential: ["password", "group"] }},
  reverseProxy: {{ essential: ["port", "mode", "backends", "certificate"] }},
  relay: {{ essential: ["port", "interface"] }},
  collector: {{ essential: ["port", "proto"] }},
  ocUser: {{ essential: ["password"] }},
  syn: {{ essential: ["mss"] }},
  group: {{ essential: ["permission"] }},
  rule: {{
    essential: ["from", "to", "action", "proto", "port", "source", "destination"],
    only: RULE_ONLY,
  }},
}};

const IFACE = [
  ["#", "What it is"],
  ["description", "Description"],
  ["disabled", "Disabled", ["", "true", "false"]],
  // Everything below `type` is what makes an interface something other than a
  // NIC the box came with — a VLAN, a bridge, a tunnel. The console offering
  // six fields of thirty meant a VLAN or a bond could be made from the terminal
  // and then not be visible, let alone editable, here.
  // No `wireguard` here on purpose: a WireGuard link needs a private key,
  // which lives under `vpn wireguard`, and the WireGuard section writes both
  // halves. Offering it here was a dead end whose Apply could never succeed.
  ["type", "Type",
    ["", "bridge", "bond", "dummy", "pppoe", "gre", "ipip", "gretap",
     "macvlan", "macsec", "l2tpv3", "vti", "wireless", "wwan"]],
  ["mtu", "MTU"], ["mss", "Clamp TCP MSS"], ["ingress-limit", "Ingress limit (Mbit/s)"], ["mac", "MAC address"], ["hw-id", "Pin to MAC"],
  ["#", "Offload"],
  ["offload gro", "GRO", ["", "true", "false"]],
  ["offload gso", "GSO", ["", "true", "false"]],
  ["offload tso", "TSO", ["", "true", "false"]],
  ["offload lro", "LRO", ["", "true", "false"]],
  ["offload sg", "Scatter-gather", ["", "true", "false"]],
  ["offload rx", "RX checksum", ["", "true", "false"]],
  ["offload tx", "TX checksum", ["", "true", "false"]],
  ["offload rxvlan", "RX VLAN", ["", "true", "false"]],
  ["offload txvlan", "TX VLAN", ["", "true", "false"]],
  ["offload ntuple", "N-tuple filters", ["", "true", "false"]],
  ["offload rxhash", "RX hashing", ["", "true", "false"]],
  ["#", "Addressing"],
  ["zone", "Zone"], ["address", "IPv4 address"], ["address6", "IPv6 address"],
  ["pd-from", "Prefix from"], ["pd-subnet", "Prefix subnet"],
  ["#", "Where it hangs"],
  ["parent", "Parent interface"],
  ["member", "Members", null, "each"],
  // The modes the kernel has, and the CLI checks the value against exactly this
  // list — so it is chosen rather than typed and misspelt.
  ["bond-mode", "Bond mode",
    ["", "active-backup", "802.3ad", "balance-rr", "balance-xor", "broadcast",
     "balance-tlb", "balance-alb"]],
  // Two different things called VLAN, which is why they were confusing under
  // one heading: *this* interface being a VLAN on a parent, and this interface
  // being a bridge (or a port on one) that filters VLANs. They are three
  // groups now, and a link is only asked the one it could answer.
  ["#", "This interface is a VLAN"],
  ["vlan", "VLAN id"],
  ["vlan-protocol", "Tag protocol", ["", "802.1q", "802.1ad"]],
  // The bridge's own switch. Its ports' tags are with the rest of what belongs
  // to a port, further down: one is set on the bridge and the others on each
  // member, and standing them under one heading is what made two different
  // things called VLAN read as one confusing setting.
  ["#", "VLAN filtering on this bridge"],
  ["vlan-aware", "Filter VLANs on this bridge", ["", "true", "false"]],
  ["#", "Tunnel endpoints"],
  ["local", "Local"], ["remote", "Remote"], ["key", "Key"], ["ttl", "TTL"],
  // Two kinds of link, not one setting with three fields: a MACVLAN takes a
  // mode and a MACsec device takes a key and a peer, and no link is both.
  ["#", "MACVLAN"],
  ["macvlan-mode", "MACVLAN mode", ["", "bridge", "private", "vepa", "passthru"]],
  ["#", "MACsec"],
  ["macsec-key", "MACsec key"], ["macsec-peer", "MACsec peer"],
  ["#", "PPPoE credentials"],
  ["pppoe username", "Username"], ["pppoe password", "Password"],
  ["pppoe service-name", "Service name"], ["pppoe ac-name", "Access concentrator"],
  ["pppoe mru", "MRU"],
  // Kernel behaviour that belongs to one link rather than to the box. Under
  // "More settings" because most links want none of it — but a multi-homed
  // firewall wants the ARP block, and the answer to "why does the peer have the
  // wrong MAC for us" is in here and nowhere else.
  ["#", "Cellular"],
  ["wwan apn", "APN"],
  ["wwan username", "Username"],
  ["wwan password", "Password"],
  ["wwan pin", "SIM PIN"],
  ["wwan ip-type", "IP type", ["", "ipv4", "ipv6", "ipv4v6"]],
  ["#", "Wireless"],
  ["wireless mode", "Role", ["", "access-point", "station"]],
  ["wireless ssid", "Network name"],
  ["wireless country", "Country"],
  ["wireless channel", "Channel"],
  ["wireless band", "Band", ["", "b", "g", "n", "a", "ac", "ax"]],
  ["wireless hide-ssid", "Hide the SSID", ["", "true", "false"]],
  ["wireless isolate-stations", "Isolate clients", ["", "true", "false"]],
  ["wireless max-stations", "Maximum clients"],
  ["wireless wpa mode", "WPA", ["", "wpa2", "wpa3", "wpa2+wpa3"]],
  ["wireless wpa passphrase", "Passphrase"],
  ["#", "NIC hardware"],
  ["ethernet speed", "Force link speed (Mbit/s)"],
  ["ethernet duplex", "Duplex", ["", "full", "half"]],
  ["ethernet rx-ring", "RX ring depth"],
  ["ethernet tx-ring", "TX ring depth"],
  ["ethernet rx-usecs", "RX coalescing (µs)"],
  ["ethernet tx-usecs", "TX coalescing (µs)"],
  ["ethernet adaptive-rx", "Adaptive RX coalescing", ["", "true", "false"]],
  ["ethernet adaptive-tx", "Adaptive TX coalescing", ["", "true", "false"]],
  ["#", "Bridge (on the bridge device)"],
  ["bridge stp", "Spanning tree", ["", "true", "false"]],
  ["bridge priority", "Bridge priority"],
  ["bridge hello-time", "Hello time (s)"],
  ["bridge max-age", "Max age (s)"],
  ["bridge forward-delay", "Forward delay (s)"],
  ["bridge ageing-time", "MAC ageing time (s)"],
  ["bridge igmp-snooping", "IGMP snooping", ["", "true", "false"]],
  ["bridge igmp-querier", "IGMP querier", ["", "true", "false"]],
  ["#", "As a port of a bridge"],
  ["bridge-port cost", "STP path cost"],
  ["bridge-port priority", "STP port priority"],
  ["bridge-port learning", "Learn MACs here", ["", "true", "false"]],
  ["vlan-tagged", "Tagged ids on this bridge port"],
  ["vlan-untagged", "Untagged id on this bridge port"],
  ["#", "Bond (on the bond device)"],
  ["bond hash-policy", "Hash policy",
    ["", "layer2", "layer2+3", "layer3+4", "encap2+3", "encap3+4"]],
  ["bond lacp-rate", "LACP rate", ["", "slow", "fast"]],
  ["bond min-links", "Minimum links"],
  ["bond primary", "Preferred member"],
  ["bond mii-interval", "Carrier check (ms)"],
  ["bond arp-interval", "ARP probe interval (ms)"],
  ["bond arp-target", "ARP probe targets", null, "each"],
  ["#", "Route-based IPsec"],
  ["vti-key", "Interface id (matched by the tunnel)"],
  ["#", "Port mirroring"],
  ["mirror-ingress", "Mirror arriving frames to"],
  ["mirror-egress", "Mirror leaving frames to"],
  ["#", "IPv4 on this link"],
  ["ip disable-forwarding", "Do not route IPv4 out", ["", "true", "false"]],
  ["ip proxy-arp", "Proxy ARP", ["", "true", "false"]],
  ["ip proxy-arp-pvlan", "Proxy ARP between private-VLAN ports", ["", "true", "false"]],
  ["ip arp-cache-timeout", "ARP cache timeout (s)"],
  ["ip arp-filter", "Only answer ARP for this link", ["", "true", "false"]],
  ["ip arp-accept", "Learn from gratuitous ARP", ["", "true", "false"]],
  ["ip arp-announce", "Announce from the target's subnet", ["", "true", "false"]],
  ["ip arp-ignore", "Ignore ARP for other links", ["", "true", "false"]],
  ["ip directed-broadcast", "Forward directed broadcasts", ["", "true", "false"]],
  ["#", "IPv6 on this link"],
  ["ipv6 disable-forwarding", "Do not route IPv6 out", ["", "true", "false"]],
  ["ipv6 no-link-local", "No automatic fe80:: address", ["", "true", "false"]],
  ["ipv6 dad-transmits", "DAD probes"],
  ["ipv6 accept-dad", "On DAD failure", ["", "0", "1", "2"]],
  ["#", "DHCP client (address dhcp)"],
  ["dhcp client-id", "Client id (option 61)", ["", "mac", "duid"]],
  ["dhcp duid", "Fixed DUID (with client-id duid)"],
  ["dhcp host-name", "Hostname (option 12)"],
  ["dhcp vendor-class-id", "Vendor class (option 60)"],
  ["dhcp user-class", "User class (option 77)"],
  ["dhcp no-default-route", "No default route from the lease", ["", "true", "false"]],
  ["dhcp default-route-distance", "Default-route metric"],
  ["dhcp reject", "Reject offers from", null, "each"],
  ["#", "DHCPv6 client (address6 dhcp)"],
  ["dhcpv6 duid", "Fixed DUID"],
  ["dhcpv6 rapid-commit", "Rapid commit", ["", "true", "false"]],
  ["dhcpv6 parameters-only", "Parameters only (no address)", ["", "true", "false"]],
  ["dhcpv6 no-release", "Do not RELEASE on link down", ["", "true", "false"]],
];

// Which links are ports of a bridge, and which of a VLAN-aware one.
//
// A port's spanning-tree cost and its VLAN membership are settings of the
// *port*, and the appliance refuses both anywhere else — "vlan-tagged/
// vlan-untagged require membership of a vlan-aware bridge" — so they are asked
// of a link some bridge names as a member, and of no other. Staged changes
// count: putting eth2 into br0 and then giving it a path cost is one piece of
// work, and a console that made it two would be arguing with itself.
function bridgeMembership() {{
  const kind = new Map(), members = new Map(), aware = new Map();
  const note = (name, leaf, value) => {{
    if (leaf === "type") kind.set(name, value);
    else if (leaf === "vlan-aware") aware.set(name, value);
    else if (leaf === "member") {{
      members.set(name, (members.get(name) || [])
        .concat(String(value).split(/[,\s]+/).filter(Boolean)));
    }}
  }};
  for (const l of lastLeaves) {{
    if (l.path[0] !== "interface" || l.path.length !== 3) continue;
    note(l.path[1], l.path[2], l.value);
  }}
  for (const entry of staged) {{
    for (const command of entry.cmds) {{
      const w = String(command).trim().split(/\s+/);
      if (w[0] !== "set" || w[1] !== "interface" || w.length !== 5) continue;
      note(w[2], w[3], w[4]);
    }}
  }}
  const ports = new Set(), tagged = new Set();
  for (const [name, list] of members) {{
    if (kind.get(name) !== "bridge") continue;
    for (const m of list) {{
      ports.add(m);
      if (aware.get(name) === "true") tagged.add(m);
    }}
  }}
  return {{ ports, tagged }};
}}

const isBridgePort = (now, row) =>
  !!row && bridgeMembership().ports.has(row.name);
const isVlanPort = (now, row) =>
  !!row && bridgeMembership().tagged.has(row.name);

// Every setting written under one word — `pppoe username`, `bridge stp` —
// belongs to the kind of link that word names. Read off the table rather than
// listed a second time, so a setting added there cannot be left ungated.
const ifaceFamily = (prefix, kinds) => Object.fromEntries(
  IFACE.filter((f) => f[0].startsWith(prefix + " ")).map((f) => [f[0], kinds]));

// The kernel tunnels. `key` is not on all of them: IPIP carries none, and the
// appliance says so rather than ignoring it.
const TUNNEL = ["gre", "ipip", "gretap", "l2tpv3"];
const KEYED_TUNNEL = ["gre", "gretap", "l2tpv3"];

const IFACE_FORM = {{
  essential: ["type", "zone", "address"],
  byValue: {{
    key: "type",
    map: {{
      // No type: an ordinary NIC, or a VLAN on one — which is a parent and an
      // id and nothing more, so both are here rather than behind "more".
      "": ["address6", "parent", "vlan", "description"],
      bridge: ["member", "vlan-aware"],
      bond: ["member", "bond-mode"],
      // A dummy link is a name and an address; there is nothing else to decide.
      dummy: ["address6", "description"],
      wireguard: [],
      pppoe: ["parent", "pppoe username", "pppoe password"],
      gre: ["local", "remote", "key"],
      ipip: ["local", "remote"],
      gretap: ["local", "remote", "key"],
      macvlan: ["parent", "macvlan-mode"],
      macsec: ["parent", "macsec-key", "macsec-peer"],
      l2tpv3: ["local", "remote", "key"],
    }},
  }},
  // What a link of this kind has at all — every line here is a refusal the
  // appliance already makes, so the mask asks for exactly what could be
  // committed. Before this, an ordinary ethernet port under "More settings"
  // was asked for a VLAN id, a bridge port's tags, a tunnel's endpoints, a
  // MACVLAN mode, a MACsec key and a PPPoE login, all at once.
  only: {{
    key: "type",
    // The address decides two families of their own: a DHCP client's options
    // are dead weight on a link with a static address.
    watch: ["type", "address", "address6"],
    map: {{
      // A parent is the link something rides on: a VLAN's trunk, a PPPoE
      // session's NIC, the interface a MACVLAN or MACsec device is made from.
      parent: ["", "pppoe", "macvlan", "macsec"],
      vlan: [""],
      "vlan-protocol": [""],
      member: ["bridge", "bond"],
      "bond-mode": ["bond"],
      "vlan-aware": ["bridge"],
      "vlan-tagged": isVlanPort,
      "vlan-untagged": isVlanPort,
      local: TUNNEL, remote: TUNNEL, ttl: TUNNEL, key: KEYED_TUNNEL,
      "macvlan-mode": ["macvlan"],
      "macsec-key": ["macsec"], "macsec-peer": ["macsec"],
      "vti-key": ["vti"],
      // A name pinned to a card by its MAC is a fact about a card. A bridge is
      // not one, and neither is a tunnel.
      "hw-id": [""],
      ...ifaceFamily("pppoe", ["pppoe"]),
      ...ifaceFamily("wwan", ["wwan"]),
      ...ifaceFamily("wireless", ["wireless"]),
      ...ifaceFamily("ethernet", [""]),
      ...ifaceFamily("bridge", ["bridge"]),
      ...ifaceFamily("bond", ["bond"]),
      ...ifaceFamily("bridge-port", isBridgePort),
      // "Only meaningful with address = dhcp", says the appliance's own model,
      // and the heading says it too — so the group appears when that is what
      // the address is.
      ...ifaceFamily("dhcp", (now) => (now.address || "").trim() === "dhcp"),
      ...ifaceFamily("dhcpv6", (now) => (now.address6 || "").trim() === "dhcp"),
    }},
  }},
}};

async function refreshInterfaces() {{
  await showInto("ifaceshow", "/api/v1/show/interfaces");
  // The live pane below was already asked for; the same answer says, per
  // configured interface, whether the kernel has it and whether it is up — no
  // second request. A configured name the appliance does not have is the
  // commonest reason an interface "does nothing", and the list is where an
  // operator looks first.
  const observed = new Map(parseLinks($("ifaceshow").textContent).map((l) => [l.name, l.state]));
  const linkState = (row) => {{
    if (!observed.size) return el("span", {{ class: "val dim", text: "—", title: "No live reading" }});
    const state = observed.get(row.name);
    if (state === "UP") return el("span", {{ class: "pill up", text: "up" }});
    if (state === "DOWN") return el("span", {{ class: "pill down", text: "down" }});
    if (state) return el("span", {{ class: "pill rest", text: "unknown" }});
    return el("span", {{
      class: "pill warn", text: "not present",
      title: "The appliance has no interface with this name right now",
    }});
  }};
  renderObjects({{
    live: {{ head: "Link", title: "Live link state as the appliance reports it", cell: linkState }},
    listId: "ifacelist", allowBare: true, toggleId: "toggleiface", toggleLabel: "New",
    addId: "addifacepanel", noun: "Interface", form: IFACE_FORM,
    fields: IFACE, nameHint: "eth0",
    path: (n) => `interface ${{n}}`,
    rows: entriesUnder(await leaves(), ["interface"]),
    // The zone is the badge because it decides whether anything the firewall
    // says applies to this interface at all.
    badge: (r) => r.zone ? {{ text: r.zone }} : {{ text: "unzoned", cls: "warn" }},
    empty: "No interfaces configured.",
  }});
}}

const ROUTE = [
  ["via", "Via"], ["dev", "Device"], ["metric", "Metric"], ["vrf", "VRF"],
  // A route with nowhere to send. Two uses: null-routing a prefix, and holding
  // a BGP summary up whether or not anything inside it is reachable.
  ["blackhole", "Discard", ["", "true", "false"]],
  ["distance", "Distance"],
];


// The three group kinds differ only in the word for a member, so one view with
// a kind picker beats three that would drift apart.
const GROUP_MEMBER = {{
  "address-group": "address", "port-group": "port",
  "domain-group": "domain", "feed-group": "url", "user-group": "user",
  "mac-group": "mac", "interface-group": "interface",
}};

async function refreshGroups() {{
  const kind = $("groupkind").value;
  const member = GROUP_MEMBER[kind];
  renderObjects({{
    listId: "grouplist", toggleId: "togglegroup", toggleLabel: "New", addId: "addgrouppanel", noun: "Group",
    fields: [[member, member.charAt(0).toUpperCase() + member.slice(1) + "es", null, "list"]],
    nameHint: "branch-offices",
    path: (n) => `firewall group ${{kind}} ${{n}}`,
    rows: entriesUnder(await leaves(), ["firewall", "group", kind]),
    badge: (r) => r[member] ? {{ text: member }} : {{ text: "empty", cls: "warn" }},
    empty: "No " + member + " groups configured.",
  }});
}}

const LB = [
  ["zone", "Zone"], ["vip", "Virtual address"],
  ["proto", "Protocol", ["", "tcp", "udp"]], ["port", "Port"],
  ["backend", "Backends", null, "each"], ["description", "Description"],
  ["disabled", "Disabled", ["", "true", "false"]],
];

async function refreshLb() {{
  await showInto("lbshow", "/api/v1/show/load-balancer");
  renderObjects({{
    listId: "lblist", form: FORMS.loadBalancer, required: "vip", toggleId: "togglelb", toggleLabel: "New", addId: "addlbpanel", noun: "Service",
    fields: LB, nameHint: "web",
    path: (n) => `load-balancer ${{n}}`,
    rows: entriesUnder(await leaves(), ["load-balancer"]),
    badge: (r) => r.vip ? {{ text: r.vip + ":" + (r.port || "?") }}
                        : {{ text: "incomplete", cls: "warn" }},
    empty: "No load-balanced services configured.",
  }});
}}

const CA = [
  ["common-name", "Common name"], ["organization", "Organization"],
  ["validity-days", "Validity (days)"], ["key-type", "Key type", ["", "ec", "rsa"]],
];
const CERT = [
  ["ca", "Signed by"], ["common-name", "Common name"],
  ["subject-alt-name", "Alt names (DNS:host, IP:addr)", null, "each"],
  ["validity-days", "Validity (days)"],
  ["key-type", "Key type", ["", "ec", "rsa"]],
  ["usage", "Usage", ["", "server", "client"]],
];

async function refreshPki() {{
  const ls = await leaves();
  renderObjects({{
    listId: "calist", form: FORMS.ca, required: "common-name", toggleId: "toggleca", toggleLabel: "New", addId: "addcapanel", noun: "Authority",
    fields: CA, nameHint: "internal",
    path: (n) => `pki ca ${{n}}`,
    rows: entriesUnder(ls, ["pki", "ca"]),
    badge: (r) => r["common-name"] ? {{ text: "ca" }} : {{ text: "incomplete", cls: "warn" }},
    empty: "No certificate authorities configured.",
  }});
  settingsPanel("acmeform", ACME, fieldsOf(ls, "pki acme"), "pki acme",
                "Automatic issuance");
}}

async function refreshCerts() {{
  await showInto("pkishow", "/api/v1/show/pki");
  renderObjects({{
    listId: "certlist", form: FORMS.cert, required: "common-name", toggleId: "togglecert", toggleLabel: "New", addId: "addcertpanel", noun: "Certificate",
    fields: CERT, nameHint: "web",
    path: (n) => `pki certificate ${{n}}`,
    rows: entriesUnder(await leaves(), ["pki", "certificate"]),
    badge: (r) => r.ca ? {{ text: r.ca }} : {{ text: "unsigned", cls: "warn" }},
    empty: "No certificates configured.",
  }});
}}

// A password an operator can type, not a crypt hash they have to produce. The
// appliance hashes it on the way in, and what is stored — and shown here after
// a commit — is only ever the hash.
const USER = [
  ["password", "Password"],
  ["group", "Management group"],
  // A second factor for the console and the API. Not for SSH — that is sshd's
  // own configuration — and not for the serial console, which is the port
  // somebody reaches for when everything else is broken.
  ["totp", "One-time code secret"],
  ["ssh-key", "SSH public keys", null, "each"],
  ["hashed-password", "Password hash"],
];
// Where a password is checked when it is not checked here. Local always goes
// first, which is why there is no order to configure.
const AAA = [["default-group", "Default group"]];
// A directory. Simple bind as the user, so what is needed is where the accounts
// live and what names one.
const AAA_LDAP = [
  ["base-dn", "Base DN"], ["user-attribute", "Account attribute"],
  // Unset is `ldaps`, so it is on the list: a control with no way back to the
  // appliance's own answer makes the operator guess which of three it was.
  ["tls", "Transport", ["", "ldaps", "starttls", "none"]],
  ["port", "Port"], ["timeout", "Timeout"],
];
const AAA_RADIUS = [
  ["secret", "Shared secret"], ["port", "Port"], ["timeout", "Timeout (s)"],
];
const AAA_TACACS = [
  ["secret", "Shared secret"], ["port", "Port"], ["timeout", "Timeout (s)"],
];
const ADMIN_GROUP = [
  ["permission", "Permission", ["read-only", "read-write"]],
];

async function refreshUsers() {{
  const aaals = await leaves();
  settingsPanel("aaa-form", AAA, fieldsOf(aaals, "system aaa"), "system aaa",
                "Where a password is checked");
  renderObjects({{
    listId: "radiuslist", required: "secret", toggleId: "toggleradius",
    toggleLabel: "New server", addId: "addradiuspanel", noun: "Server",
    fields: AAA_RADIUS, nameHint: "10.0.0.50",
    path: (n) => `system aaa radius ${{n}}`,
    rows: entriesUnder(aaals, ["system", "aaa", "radius"]),
    // The secret is never a badge. Everything else about the server is.
    badge: (r) => r.secret ? {{ text: "port " + (r.port || 1812) }}
                           : {{ text: "no secret", cls: "warn" }},
    empty: "No authentication servers — accounts are local only.",
  }});
  renderObjects({{
    listId: "ldaplist", required: "base-dn", toggleId: "toggleldap",
    toggleLabel: "New directory", addId: "addldappanel", noun: "Directory",
    fields: AAA_LDAP, nameHint: "ldap.example.com",
    path: (n) => `system aaa ldap ${{n}}`,
    rows: entriesUnder(aaals, ["system", "aaa", "ldap"]),
    // The transport is the thing worth seeing at a glance: `none` means the
    // bind password crosses the wire in the clear.
    badge: (r) => (r.tls || "ldaps") === "none"
      ? {{ text: "no TLS", cls: "warn" }}
      : {{ text: r.tls || "ldaps" }},
    empty: "No directories configured.",
  }});
  renderObjects({{
    listId: "tacacslist", required: "secret", toggleId: "toggletacacs",
    toggleLabel: "New server", addId: "addtacacspanel", noun: "Server",
    fields: AAA_TACACS, nameHint: "10.0.0.49",
    path: (n) => `system aaa tacacs ${{n}}`,
    rows: entriesUnder(aaals, ["system", "aaa", "tacacs"]),
    // The secret is never a badge, exactly as with RADIUS.
    badge: (r) => r.secret ? {{ text: "port " + (r.port || 49) }}
                           : {{ text: "no secret", cls: "warn" }},
    empty: "No TACACS+ servers configured.",
  }});
  renderObjects({{
    listId: "userlist", form: FORMS.user, toggleId: "toggleuser", toggleLabel: "New", addId: "adduserpanel", noun: "Administrator",
    fields: USER, nameHint: "admin",
    path: (n) => `system login ${{n}}`,
    rows: entriesUnder(await leaves(), ["system", "login"]),
    // Key-only is the default and the better posture, so it is stated rather
    // than left as an empty column an operator has to interpret.
    // Two things are worth reading at a glance, and management access is the
    // one that decides what this account can do to the firewall — so it is the
    // badge, and the login method is the second line.
    badge: (r) => r.group ? {{ text: r.group }}
                          : {{ text: "no management access", cls: "warn" }},
    empty: "No administrators configured.",
    emptyHint: "Until an account exists, the management token is the only way in.",
    emptyAction: "Add an administrator",
  }});
  renderObjects({{
    listId: "admingrouplist", form: FORMS.group, required: "permission", toggleId: "toggleadmingroup", toggleLabel: "New group", addId: "addadmingrouppanel", noun: "Group",
    fields: ADMIN_GROUP, nameHint: "operators",
    path: (n) => `system group ${{n}}`,
    rows: entriesUnder(await leaves(), ["system", "group"]),
    badge: (r) => r.permission === "read-write"
      ? {{ text: "read-write", cls: "warn" }}
      : {{ text: "read-only" }},
    empty: "No permission groups configured.",
  }});
  // Who may manage the box, as the appliance itself answers — a console that
  // only echoed its own form could not show an account the CLI added.
  await showInto("usersshow", "/api/v1/show/users");
}}

async function refreshSynproxy() {{
  renderObjects({{
    listId: "synlist", form: FORMS.syn, allowBare: true, toggleId: "togglesyn", toggleLabel: "New", addId: "addsynpanel", noun: "Port",
    fields: [["mss", "MSS"]], nameHint: "443", nameLabel: "TCP port", nameBounds: [1, 65535],
    path: (n) => `firewall syn-protect ${{n}}`,
    // `syn-protect` is written as one flat line under `firewall`, not as a
    // named block, so `entriesUnder` cannot see it: the port IS the value.
    rows: (await leaves())
      .filter((l) => l.node === "firewall" && l.path[1] === "syn-protect")
      .map((l) => {{
        const words = String(l.value).split(/\s+/);
        return words[1] === "mss" ? {{ name: words[0], mss: words[2] }} : {{ name: words[0] }};
      }}),
    badge: (r) => ({{ text: "tcp/" + r.name }}),
    empty: "No SYN-protected ports configured.",
  }});
}}

// An operational command: it has already happened by the time it returns, so
// there is nothing to stage and nothing to discard.
async function clearOp(path) {{
  if (target) {{
    banner("You are looking at " + target + ". A block can only be lifted on this " +
           "appliance, so nothing was done.", "note");
    return;
  }}
  try {{
    const r = await api("/api/v1/clear/" + path, {{ method: "POST" }});
    showResult({{ ok: true, output: await r.text() }}, true);
  }} catch (e) {{
    showResult({{ ok: false, output: String(e.message || e) }}, true);
  }}
  await refreshIds();
}}

async function refreshIds() {{
  const list = $("blocklist");
  list.textContent = "";
  try {{
    const blocks = (await text("/api/v1/show/ids/blocks")).trimEnd().split("\n");
    // The same board every other list is read on, so a run-time block reads as
    // the same kind of thing as a rule rather than as a different console.
    const body = el("tbody", {{}});
    for (const line of blocks) {{
      const addr = (line.match(/(\d+\.\d+\.\d+\.\d+(?:\/\d+)?)/) || [])[1];
      if (!addr) continue;
      body.append(el("tr", {{ class: "drop" }}, [
        el("td", {{ class: "mark" }}, [el("span", {{ class: "act drop", text: "blocked" }})]),
        el("td", {{}}, [el("span", {{ class: "val", text: line.trim() }})]),
        el("td", {{ class: "end" }}, [el("button", {{
          class: "btn", text: "Lift",
          onclick: () => clearOp("ids/block/" + encodeURIComponent(addr.split("/")[0])),
        }})]),
      ]));
    }}
    if (!body.children.length) {{
      list.append(el("p", {{ class: "empty", text: "Nothing is blocked." }}));
    }} else {{
      list.append(el("div", {{ class: "tblwrap" }}, [
        el("table", {{ class: "otbl" }}, [
          el("thead", {{}}, [el("tr", {{}}, ["", "Source", ""].map((h) => el("th", {{ text: h }})))]),
          body,
        ]),
      ]));
    }}
  }} catch (e) {{
    list.append(el("p", {{ class: "empty err", text: String(e.message || e) }}));
  }}

  settingsPanel("svc-ids", SVC_IDS, fieldsOf(await leaves(), "services ids"),
                "services ids", "Detection");

  for (const [id, path] of [["idsshow", "/api/v1/show/ids"],
                            ["alertshow", "/api/v1/show/ids/alerts"]]) {{
    await showInto(id, path);
  }}
}}

// NAT64 (roadmap C10). The prefix is well-known on purpose: 64:ff9b::/96 is
// what a resolver synthesising DNS64 answers uses by default, so an appliance
// that picks its own has to teach every client about it.
// The kernel-parameter escape hatch. One field, because that is all it is: a
// name the kernel knows and a value. The refusal for anything outside net.*/vm.*
// lives in the appliance, so the console does not need its own opinion.
const SYSCTL = [["value", "Value"]];

const NAT64 = [
  ["enabled", "Enabled", ["", "true", "false"]],
  ["prefix", "Prefix"],
  ["pool", "IPv4 pool"],
  ["interface", "Interface"],
  ["dns64", "Synthesise DNS answers", ["", "true", "false"]],
];

// NPTv6 (roadmap C16). Both prefixes must be the same length: the translation
// is a checksum-neutral swap of the network part, so there is nothing to map
// unequal lengths onto.
const NPT66 = [
  ["interface", "Interface"],
  ["internal", "Internal prefix"], ["external", "External prefix"],
  ["description", "Description"],
];

const VRRP = [
  ["#", "The address being held"],
  ["interface", "Interface"], ["vrid", "Virtual router ID"],
  ["virtual-address", "Virtual addresses", null, "list"],
  ["prefix-length", "Prefix length"],
  ["address-interface", "Address interface"],
  ["#", "Who holds it"],
  ["priority", "Priority"], ["preempt", "Preempt", ["", "true", "false"]],
  ["advert-interval", "Advert interval (ms)"],
  ["#", "When to give it up"],
  ["track-interface", "Tracked interfaces", null, "list"],
  ["priority-decrement", "Priority decrement"],
];

// The two halves of a pair. Separate from VRRP on purpose: VRRP decides which
// box holds the address, and these decide what the other box knows when it
// does — a pair with VRRP alone fails over to a firewall that has neither the
// configuration nor the connections.
const HA = [
  ["mode", "Election mode", ["", "witness", "two-node"]],
  ["enabled", "Activate HA", ["", "true", "false"]],
  ["witness", "Witness IP:port (witness mode only)"],
  ["sync-interface", "Dedicated control interface"],
  ["node", "Member", ["", "1", "2"]],
  ["priority", "Election priority"],
  ["preempt", "Preempt after state sync", ["", "true", "false"]],
  ["cluster", "Cluster identifier"],
  ["management-fingerprint", "Local management TLS fingerprint"],
  ["peer-identity", "Peer identity JSON", null, null, "secret"],
  ["lease-ms", "Forwarding lease (ms)"],
  ["io-timeout-ms", "Heartbeat exchange budget (ms)"],
  ["heartbeat-listen", "Local heartbeat IP:port endpoints", null, "list"],
  ["heartbeat-peer", "Peer heartbeat IP:port endpoints", null, "list"],
  ["peer-timeout-ms", "Two-node peer timeout (ms)"],
  ["startup-delay-ms", "Two-node startup delay (ms)"],
];
const HA_WITNESS = [
  ["listen", "Witness listen IP:port"],
  ["key", "Derived witness key", null, null, "secret"],
  ["member", "Member addresses", null, "list"],
  ["cluster", "Witness cluster identifier"],
  ["lease-ms", "Lease granted (ms)"],
  ["peer-silence-ms", "Peer silence before lone takeover (ms)"],
  ["secret", "Enrollment credential (deprecated)", null, null, "secret"],
];
const CONFIG_SYNC = [
  ["peer", "Peers", null, "list"], ["secret", "Shared secret", null, null, "secret"],
  ["peer-fingerprint", "Peer TLS fingerprint"],
];
const CONNTRACK_SYNC = [
  ["peer", "Peers", null, "list"], ["listen", "Listen on"], ["interval", "Interval (s)"],
];


// The box services. Every list here is the same field set the CLI's completion
// table offers under that node — derived from it rather than retyped, because a
// console that knows a different set of fields than the CLI is a console that
// will one day refuse something the appliance accepts.
// Twelve boxes at once for a resolver whose whole job, most days, is "ask
// these servers, answer on these links". The rest — what it will not forward,
// what it answers out of its own pocket, how long it keeps an answer — is real
// and is one click away.
const SVC_DNS = [
  ["#", "Where it asks, and who it answers"],
  ["upstream", "Upstream servers", null, "list"], ["serve-on", "Serve on", null, "list"],
  ["local-domain", "Local domain"],
  ["#", "What it will not do"],
  ["allow-from", "Allow queries from", null, "each"],
  ["dont-query", "Never forward", null, "each"],
  ["blocklist", "Blocklists", null, "each"],
  ["#", "What it answers itself"],
  ["host-override", "Host overrides", null, "each"],
  ["txt-record", "TXT records", null, "each"],
  ["#", "Privacy and caching"],
  // Setting this takes the plaintext servers above out of the resolver: they
  // become the proxy's bootstrap, answering the one question its own hostname
  // poses rather than every question.
  ["secure-upstream", "Encrypted upstreams", null, "each"],
  ["dnssec", "DNSSEC", ["", "no", "yes", "allow-downgrade"]],
  ["cache-size", "Cache size"], ["negative-ttl", "Negative TTL (s)"],
];
const SVC_NTP = [
  ["upstream", "Upstream sources", null, "list"], ["serve-on", "Serve on", null, "list"],
  ["allow-from", "Allow from", null, "list"],
];
const SVC_SSH = [
  ["enable", "Enabled", ["", "true", "false"]], ["port", "Port"],
  ["listen-address", "Listen address"],
  ["password-authentication", "Passwords", ["", "true", "false"]],
  // VERBOSE is the one worth offering: it logs the fingerprint of the key that
  // was used, which turns "somebody logged in as admin" into "this key did".
  ["loglevel", "Log level",
   ["", "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG1", "DEBUG2", "DEBUG3"]],
];
// The console configuring the console. TLS is on by default and the box mints
// its own certificate, so the reasons to touch this are: bring a certificate of
// your own, move the port, widen the bind — or turn TLS off, which only makes
// sense on loopback or behind a terminator that already speaks it.
const SVC_WEB = [
  ["confirm-timeout", "Confirmation window (seconds)"],
  ["enable", "Enabled", ["", "true", "false"]], ["port", "Port"],
  ["listen-address", "Listen address"],
  ["tls", "Serve HTTPS", ["", "true", "false"]],
  ["tls-cert", "Certificate chain (PEM)"],
  ["tls-key", "Private key (PEM)"],
];
const SVC_SNMP = [
  ["community", "Community"], ["listen", "Listen"], ["location", "Location"],
  ["contact", "Contact"], ["allow", "Allow from", null, "list"],
];
const SVC_LLDP = [["enable", "Enabled", ["", "true", "false"]], ["interface", "Interfaces", null, "list"]];
const SVC_MDNS = [["interface", "Interfaces", null, "list"]];
const SVC_DYNDNS = [
  ["provider", "Provider", ["", "dyndns2", "cloudflare", "duckdns", "noip"]],
  ["server", "Server"], ["hostname", "Hostname"],
  // No keyboard, locale or time zone here: those are `system` settings and had
  // been copied in, so touching one built `set services dyndns timezone …` —
  // a path the appliance does not have, and a refusal takes the whole batch
  // with it. They are on the System page, which is where they are written.
  ["login", "Login"], ["password", "Password"], ["interface", "Interface"],
];
const SVC_DHCPRELAY = [
  ["interface", "Interfaces", null, "list"],
  ["server", "Server (v4)", null, "list"], ["server6", "Server (v6)", null, "list"],
];
// The BNG role (C17). The subscriber list is objects rather than fields, so it
// gets its own panel below; these are the concentrator's own settings.
const SVC_PPPOE_SERVER = [
  ["interface", "Serve on"], ["local-address", "Gateway address"],
  ["pool-start", "First pool address"], ["max-sessions", "Max sessions"],
  ["dns", "Offer DNS", null, "list"],
  ["service-name", "Service name"], ["ac-name", "Concentrator name"],
  ["mtu", "Session MTU"], ["zone", "Zone"],
];
// A subscriber of the concentrator above. `password` is a secret the appliance
// redacts on read, so the field is write-only in the ordinary way.
const PPPOE_USER = [
  ["password", "Password"], ["address", "Fixed address"],
];
const SVC_PORTAL = [
  ["zone", "Gated zone"], ["port", "Port"], ["passphrase", "Passphrase"],
  ["session-timeout", "Session (s)"], ["message", "Message"],
];
const SVC_PORTMAP = [
  ["zone", "Asking zone"], ["wan-zone", "Opens on"],
  ["max-lifetime", "Max lifetime (s)"],
  ["allow-privileged", "Below 1024", ["", "true", "false"]],
];
const SVC_ALERTS = [["webhook", "Webhooks", null, "each"]];
// Intrusion detection (roadmap C11). Repeatable fields are `each`, because a
// second watched link or a second rule file is an addition, not a replacement.
const SVC_IDS = [
  ["interface", "Links to watch", null, "each"],
  ["ruleset", "Rule files", null, "each"],
  ["rule", "Rules", null, "each"],
  ["#", "What counts as inside"],
  ["home-net", "Home networks", null, "each"],
  ["#", "Blocking on an alert"],
  ["block-on-alert", "Block the source", ["", "true", "false"]],
  ["never-block", "Never block", null, "each"],
  ["block-severity", "Least severe that blocks"],
  ["block-duration", "How long a block lasts (s)"],
  ["sni-block", "Refuse these server names", null, "each"],
];
// Flow export (roadmap C12).
const SVC_FLOW = [
  ["collector", "Collector (host:port)"],
  ["interval", "Seconds between exports"],
  ["domain", "Observation domain id"],
];
const SVC_ALERTMAIL = [
  ["#", "The message"],
  ["to", "To"], ["from", "From"],
  ["#", "The relay it goes through"],
  ["relay", "Relay"], ["port", "Port"],
  ["starttls", "STARTTLS", ["", "true", "false"]],
  ["user", "User"], ["password", "Password"],
];
const RPROXY = [
  ["mode", "Protocol", ["", "http", "tcp"]],
  ["port", "Listen port"], ["certificate", "Certificate"],
  ["backends", "Backends", null, "list"], ["disabled", "Disabled", ["", "true", "false"]],
];
const BRELAY = [
  ["port", "UDP port"], ["interface", "Interfaces", null, "list"],
  ["description", "Description"], ["disabled", "Disabled", ["", "true", "false"]],
];
const SLTARGET = [
  ["port", "Port"], ["proto", "Protocol", ["", "udp", "tcp"]],
  ["level", "Level",
    ["", "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]],
  // Empty means every facility, which is why "all" is not on this list: it is
  // the absence of a selector, not one more thing to tick.
  ["facility", "Facilities",
    ["auth", "authpriv", "cron", "daemon", "ftp", "kern", "lpr", "mail", "news",
     "syslog", "user", "uucp", "local0", "local1", "local2", "local3", "local4",
     "local5", "local6", "local7"], "list"],
];


// The interior gateway protocols. Field lists mirror the CLI's completion
// tables node for node — see the services section for why they are derived
// rather than retyped.
const IGP_OSPF = [
  ["#", "Where it speaks"],
  ["interface", "Interfaces", null, "list"], ["area", "Area"],
  ["network-type", "Network type", ["", "broadcast", "point-to-point"]],
  ["passive-interface", "Passive", null, "list"], ["vrf", "VRF"],
  ["secondary-subnets", "Advertise every subnet", ["", "true", "false"]],
  ["mtu-ignore", "Accept a larger MTU", ["", "true", "false"]],
  ["#", "How it is preferred"],
  ["cost", "Cost"], ["router-priority", "Priority"],
  ["stub-area", "Stub areas", null, "list"], ["nssa-area", "NSSA areas", null, "list"],
  ["totally-stubby-area", "Totally stubby areas", null, "list"],
  ["totally-nssa-area", "Totally NSSA areas", null, "list"],
  ["stub-default-cost", "Stub default cost"],
  ["nssa-default-area", "NSSA default area"],
  ["#", "What it carries in"],
  redist("ospf"),
  ["redistribute-metric", "Redistribute metric"],
  ["#", "Who it trusts"],
  ["auth-type", "Auth", ["", "none", "text", "md5"]],
  ["auth-key", "Auth key"], ["auth-key-id", "Key id"],
  ["auth-replay-protection", "Replay protection", ["", "true", "false"]],
  ["#", "How fast it notices"],
  ["hello-interval", "Hello (s)"], ["dead-interval", "Dead (s)"],
  ["bfd", "BFD", ["", "true", "false"]],
  ["graceful-restart", "Graceful restart", ["", "true", "false"]],
  ["graceful-restart-period", "Restart period (s)"],
];
const IGP_OSPF3 = [
  ["#", "Where it speaks"],
  ["interface", "Interfaces", null, "list"], ["area", "Area"],
  ["network-type", "Network type", ["", "broadcast", "point-to-point"]],
  ["instance-id", "Instance id"],
  ["mtu-ignore", "Accept a larger MTU", ["", "true", "false"]],
  ["#", "How it is preferred"],
  ["cost", "Cost"], ["router-priority", "Priority"],
  ["#", "What it carries in"],
  // Wren's OSPFv3 has `redistribute-static` and nothing else, so static is the
  // only source it can carry. Offering the others let an operator tick one and
  // get a refusal on Apply.
  ["redistribute", "Redistribute", ["static"], "list"],
  ["redistribute-metric", "Redistribute metric"],
  ["#", "How fast it notices"],
  ["bfd", "BFD", ["", "true", "false"]],
];
const IGP_ISIS = [
  ["#", "Identity"],
  ["system-id", "System id"], ["area", "Area"],
  ["level", "Level", ["", "1", "2", "1-2"]],
  ["#", "Where it speaks"],
  ["interface", "Interfaces", null, "list"],
  ["network-type", "Network type", ["", "broadcast", "point-to-point"]],
  ["vrf", "VRF"],
  ["#", "How it is preferred"],
  ["metric", "Metric"], ["priority", "Priority"],
  ["#", "What it carries in"],
  redist("isis"), ["redistribute-metric", "Redistribute metric"],
  // Level-2 routes into level-1, which is how a level-1 area reaches anything
  // that is not in it without a default route.
  ["l2-to-l1-leaking", "Leak L2 into L1", ["", "true", "false"]],
  ["#", "Who it trusts"],
  ["auth-type", "Auth", ["", "none", "text", "hmac-md5", "hmac-sha256"]],
  ["auth-key", "Auth key"], ["auth-key-id", "Key id"],
  ["#", "How fast it notices"],
  ["hello-interval", "Hello (s)"], ["bfd", "BFD", ["", "true", "false"]],
];
// Shortest path bridging (IEEE 802.1aq): an IS-IS instance of its own that
// builds layer-2 trees, so its settings are a bridge's, not a router's. The
// ports, VIDs, services and addresses are objects below the mask.
const IGP_SPB = [
  ["#", "Identity"],
  ["system-id", "System id"], ["bridge-priority", "Bridge priority"],
  ["sp-source-id", "SP source id"], ["area", "Area"], ["mt-id", "Topology id"],
  // A neighbour whose identifier differs is in another region, and the link to
  // it carries no SPB traffic.
  ["#", "The same on every bridge of the region"],
  ["mcid-name", "MCID name"], ["mcid-revision", "MCID revision"], ["spvid-pool", "SPVID pool"],
  ["#", "What waits for a neighbour to agree"],
  ["mcid-check", "MCID check", ["", "strict", "ignore"]],
  ["digest-convention", "Digest convention", ["", "loop-free-both", "loop-free-mcast-only", "off"]],
  ["#", "How fast it notices"],
  ["hello-interval", "Hello interval"], ["hello-multiplier", "Hello multiplier"],
  ["#", "How much it holds"],
  ["max-lsps", "LSP limit"], ["unicast-entries", "Unicast entries"],
  ["multicast-entries", "Multicast trees"], ["learned-macs", "Learned MACs"],
  ["#", "Who it trusts"],
  ["auth-type", "Auth", ["", "none", "text", "hmac-md5", "hmac-sha256"]],
  ["auth-key", "Auth key"], ["auth-key-id", "Key id"],
];
const SPB_PORT = [["metric", "Metric"], ["port-id", "Port id"]];
// A VID is either an SPBM backbone VID, which carries I-SID services, or an
// SPBV VID, which is a customer VLAN and needs an SPVID of its own.
const SPB_VID = [
  ["mode", "Mode", ["", "spbm", "spbv"]],
  ["ect", "ECT algorithm"], ["spvid", "SPVID"],
];
const SPB_SERVICE = [
  ["bvid", "B-VID"],
  ["transmit", "Transmit", ["", "true", "false"]],
  ["receive", "Receive", ["", "true", "false"]],
];
const SPB_MAC = [
  ["vid", "VID"],
  ["transmit", "Transmit", ["", "true", "false"]],
  ["receive", "Receive", ["", "true", "false"]],
];
// A customer port, or one VLAN on it, joining a service or an SPBV VID. No VID
// (or 0) is the whole port, untagged.
const SPB_ATTACHMENT = [["vid", "Customer VID"]];

// The VIDs of one mode, configured or staged: a service names an SPBM B-VID and
// an SPBV address an SPBV VID, and offering the other kind is offering a
// refusal. `null` where there is none yet, so the box stays one to type in.
function spbVids(mode) {{
  const out = entriesUnder(lastLeaves, ["protocols", "spb", "bvid"])
    .filter((r) => r.mode === mode).map((r) => r.name);
  const wanted = new RegExp("^set protocols spb bvid (\\d+) mode " + mode + "$");
  for (const entry of staged) {{
    for (const command of entry.cmds) {{
      const m = command.match(wanted);
      if (m && !out.includes(m[1])) out.push(m[1]);
    }}
  }}
  return out.length ? out : null;
}}

// What an attachment can join: every service, and every SPBV VID. Both carry
// their attachments the same way, so one list serves both, as WireGuard peers
// are one list under whichever interface is picked.
function spbAttachTargets(ls) {{
  const services = entriesUnder(ls, ["protocols", "spb", "service"])
    .map((r) => ({{ value: "service " + r.name, text: "I-SID " + r.name }}));
  const vids = entriesUnder(ls, ["protocols", "spb", "bvid"])
    .filter((r) => r.mode === "spbv")
    .map((r) => ({{ value: "bvid " + r.name, text: "SPBV VID " + r.name }}));
  return services.concat(vids);
}}

// The attachments under one service or VID. One with a customer VID is a block
// and arrives as rows; one without is a bare `attachment <if>` leaf, which the
// rows do not see, so those are added by name.
function spbAttachments(ls, target) {{
  const prefix = ["protocols", "spb", ...target.split(" "), "attachment"];
  const rows = entriesUnder(ls, prefix);
  const have = new Set(rows.map((r) => r.name));
  const node = prefix.slice(0, -1).join(" ");
  for (const l of ls) {{
    if (l.node !== node || l.path[l.path.length - 1] !== "attachment") continue;
    for (const name of String(l.value).split(",")) {{
      if (name && !have.has(name)) {{ have.add(name); rows.push({{ name }}); }}
    }}
  }}
  return rows;
}}
const IGP_RIP = [
  ["interface", "Interfaces", null, "list"], redist("rip"),
  ["redistribute-metric", "Redistribute metric"],
  ["bfd", "BFD", ["", "true", "false"]], ["vrf", "VRF"],
];
const IGP_RIPNG = [
  ["interface", "Interfaces", null, "list"], redist("rip"),
  ["redistribute-metric", "Redistribute metric"],
];
const BABEL_LINK = [["rxcost", "Receive cost"]];
const IGP_BABEL = [
  ["interface", "Interfaces", null, "list"], ["network", "Networks", null, "list"], ["router-id", "Router id"],
  redist("babel"), ["redistribute-metric", "Redistribute metric"],
  ["max-neighbors", "Neighbour limit"], ["max-routes", "Route limit"],
  ["max-routes-per-neighbor", "Route limit per neighbour"],
  ["bfd", "BFD", ["", "true", "false"]], ["vrf", "VRF"],
];
const MULTICAST = [
  ["#", "Which half is on"],
  ["enabled", "Enabled", ["", "true", "false"]],
  ["igmp", "IGMP (IPv4)", ["", "true", "false"]],
  ["mld", "MLD (IPv6)", ["", "true", "false"]],
  ["igmp-version", "IGMP version", ["", "2", "3"]],
  ["#", "How it asks who is listening"],
  ["query-interval", "Query interval"],
  ["query-response-interval", "Response interval"],
  ["robustness", "Robustness"],
  // PIM writes under `protocols multicast` too: the keys carry the sub-node, so
  // a field here is the command it already is. Its own group, because it answers
  // a different question — the querier asks who on this segment is listening,
  // PIM decides which segment a group reaches at all — but not its own mask,
  // because a second Stage button beside the first says nothing about which of
  // them commits what.
  ["#", "Between segments (PIM-SM)"],
  ["pim enabled", "Route between segments", ["", "true", "false"]],
  ["pim rp-address", "Rendezvous point"],
  ["pim interface", "Speaks on", null, "each"],
  ["pim hello-interval", "Hello interval"],
  ["pim spt-threshold", "Source-tree threshold"],
];
// An interface either faces receivers or faces where the traffic comes from.
const MULTICAST_IFACE = [
  // The three the appliance takes, from MULTICAST_ROLES. `disabled` was offered
  // here and is not one of them: picking it produced a command that could only
  // be refused, and a refusal takes the rest of the batch with it.
  ["role", "Role", ["", "querier", "upstream", "downstream"]],
  ["igmp-version", "IGMP version", ["", "2", "3"]],
];
// A VRF is a table plus the links that use it. Import and export are route
// targets: what may cross in, and what this one offers out.
const VRF = [
  ["table", "Routing table id"], ["rd", "Route distinguisher"],
  ["interface", "Interfaces", null, "list"],
  ["import", "Import targets", null, "list"],
  ["export", "Export targets", null, "list"],
];
const ACME = [
  ["email", "Contact address"],
  ["directory-url", "Directory URL"],
  ["challenge", "Challenge", ["", "http-01", "dns-01"]],
  ["agree-tos", "Terms accepted", ["", "true", "false"]],
];

const IGP_BFD = [
  ["#", "How fast it decides"],
  ["min-tx", "Min TX (ms)"], ["min-rx", "Min RX (ms)"],
  ["detect-mult", "Detect multiplier"],
  ["#", "Echo mode"],
  ["echo", "Echo", ["", "true", "false"]], ["echo-interval", "Echo interval (ms)"],
  ["#", "Who it trusts"],
  ["auth-type", "Auth",
    ["", "simple", "keyed-md5", "meticulous-md5", "keyed-sha1", "meticulous-sha1"]],
  ["auth-key", "Auth key"], ["auth-key-id", "Key id"],
  ["#", "Neighbours several hops away"],
  ["multihop min-tx", "Multihop min TX (ms)"], ["multihop min-rx", "Multihop min RX (ms)"],
  ["multihop detect-mult", "Multihop detect multiplier"],
];


// `failover` is the default and is not written to the configuration, so an
// applied failover reads back as unset — saying which one is the default is
// the difference between "my change was lost" and "nothing to write".
const WAN_MODE = [["mode", "Mode", ["", "failover", "load-balance"]]];
const WAN_UPLINK = [
  ["priority", "Priority"], ["weight", "Weight"], ["table", "Route table"],
  ["gateway", "Gateway"],
  // A nested block: `check target`, not `check`. The old key wrote a path the
  // appliance does not have, so failover checking was unconfigurable.
  ["check target", "Health check targets", null, "each"],
  ["check interval", "Probe interval (s)"], ["check timeout", "Probe timeout (s)"],
  ["check fail", "Losses to fail"], ["check rise", "Successes to recover"],
  // Out of SLA is not the same as down: a link that answers every probe in
  // 400 ms is up by any reachability test and useless for a call.
  ["#", "What counts as good enough"],
  ["check latency", "Latency limit (ms)"], ["check jitter", "Jitter limit (ms)"],
  ["check loss", "Loss limit (%)"], ["check probes", "Probes per round"],
];
// Steering. Failover answers "the uplink died, now what"; this answers the
// question before it — which traffic belongs on which uplink, and when it moves.
const WAN_POLICY = [
  ["uplink", "Preferred uplinks", null, "each"],
  ["#", "What it matches"],
  ["source", "Source"], ["destination", "Destination"],
  ["proto", "Protocol", ["", "tcp", "udp"]],
  ["source-port", "Source port"], ["destination-port", "Destination port"],
  ["#", "When nothing qualifies"],
  ["strict", "Hold rather than degrade", ["", "true", "false"]],
  ["disabled", "Disabled", ["", "true", "false"]],
];
const OC_SERVER = [
  ["#", "Where clients arrive"],
  ["port", "Port"], ["certificate", "Certificate"], ["zone", "Zone"],
  ["disabled", "Disabled", ["", "true", "false"]],
  ["#", "What they get"],
  ["pool", "Client pool"], ["dns", "DNS", null, "list"], ["routes", "Pushed routes", null, "list"],
  ["default-route", "Default route", ["", "true", "false"]],
];
const OC_USER = [["password", "Password"]];
const PLIST_RULE = [["prefix", "Prefix"], ["ge", "Length ≥"], ["le", "Length ≤"]];

// What crosses between the protocols and the kernel, and which route map decides
// it. This is where a redistribution is actually filtered: a protocol's own
// `redistribute` says *that* it offers its routes, and these say which of them
// survive on the way in and on the way back out.
//
// Named by protocol on purpose — `import bgp` is the command — and the value is
// a route map, so the field offers the maps this box has rather than asking for
// one to be spelled from memory.
const REDIST_FILTERS = [
  ["#", "Coming in, before the routing table takes it"],
  ["import connected", "Connected"], ["import static", "Static"],
  ["import kernel", "Kernel"], ["import bgp", "BGP"],
  ["import ospf", "OSPFv2"], ["import isis", "IS-IS"],
  ["import rip", "RIP"], ["import ripng", "RIPng"], ["import babel", "Babel"],
  ["#", "Going back out to a protocol or to the kernel"],
  ["export kernel", "Kernel"], ["export bgp", "BGP"],
  ["export ospf", "OSPFv2"], ["export isis", "IS-IS"],
  ["export rip", "RIP"], ["export ripng", "RIPng"], ["export babel", "Babel"],
];
// One question — which route map does this go through — asked about nine route
// sources in two directions, so it is laid out as the table it is. Connected
// and static routes have no export cell because there is nothing to export
// them *to*: you send routes to a protocol, and neither of those is one.
const REDIST_FILTER_TABLE = {{
  matrix: {{
    corner: "Route source",
    cols: [["import", "Coming in"], ["export", "Going back out"]],
    rows: [
      ["connected", "Connected"], ["static", "Static"], ["kernel", "Kernel"],
      ["bgp", "BGP"], ["ospf", "OSPFv2"], ["isis", "IS-IS"],
      ["rip", "RIP"], ["ripng", "RIPng"], ["babel", "Babel"],
    ],
  }},
}};
// The map itself has one setting; everything else is a numbered rule under it.
const RMAP = [["default", "Default", ["", "permit", "deny"]]];
// A rule matches, then changes. The nested `match`/`set` blocks are ordinary
// two-word keys — `set policy route-map m rule 5 match prefix-list x` is exactly
// the command, so nothing here has to know they are nested.
const RMAP_RULE = [
  ["action", "Action", ["", "permit", "deny"]],
  ["#", "What it matches"],
  ["match prefix-list", "Prefix list"],
  ["match prefix", "Prefix pattern"],
  ["match protocol", "Protocol",
    ["", "connected", "static", "kernel", "bgp", "ospf", "isis", "rip", "babel"]],
  ["match metric-ge", "Metric ≥"],
  ["match metric-le", "Metric ≤"],
  ["#", "What it changes"],
  ["set next-hop", "Next hop"],
  ["set metric", "Metric"],
  ["set add-metric", "Metric delta"],
  ["set preference", "Preference"],
  // The first replaces the set and the second adds to it — the appliance's own
  // distinction — so one is a `pick` (written whole, no clearing first) and the
  // other a `list` (cleared, then written). Both offer the well-known names.
  ["set community", "Communities", null, "pick"],
  ["set add-community", "Add community", null, "list"],
  ["set large-community", "Large communities"],
  ["set add-large-community", "Add large community"],
  ["set ext-community", "Extended communities"],
  ["set add-ext-community", "Add extended community"],
];
// Policy routing. Ordinary routing asks where a packet is going; these ask the
// other questions and send the answer to a different table.
const PBR = [
  ["table", "Routing table"],
  ["#", "What it matches"],
  ["source", "Source"], ["destination", "Destination"],
  ["interface", "Arrived on"],
  ["proto", "Protocol", ["", "tcp", "udp"]],
  ["source-port", "Source port"], ["destination-port", "Destination port"],
  ["#", "Where it sits"],
  ["priority", "Priority"], ["disabled", "Disabled", ["", "true", "false"]],
];

const SYS_IDENT = [
  ["hostname", "Hostname"],
  // Where the box is and how its console is typed on. The time zone is the one
  // an operator notices: every log line and every certificate date is read
  // through it, and a box left on UTC is read wrong rather than not at all.
  ["timezone", "Time zone"],
  ["keyboard", "Console keyboard"],
  ["locale", "Locale"],
  // The port somebody reaches for when the network this box manages is the
  // thing that is broken. The speed is a closed set and a short one — a serial
  // console runs at one of five rates and has done for thirty years — so it is
  // the one of these four that can be a dropdown outright.
  ["console device", "Serial console"],
  ["console speed", "Console speed",
   ["", "9600", "19200", "38400", "57600", "115200"]],
  ["commit-revisions", "Revisions kept"],
  // The History view tells an operator to turn this on here, so it has to be
  // here. It was not: the console could read the history and not start it.
  ["metrics enable", "Keep a history", ["", "true", "false"]],
];
const SYS_FLEET = [
  ["controller-url", "Controller HTTPS URL"], ["node-id", "Enrolled node ID"],
  ["enrollment-token", "Enrollment token", null, null, "secret"], ["ca-certificate", "Controller CA file"],
  ["client-certificate", "Client certificate file"], ["client-key", "Private client key file"],
  ["signing-key", "Ed25519 signing public key"], ["poll-interval", "Check-in interval (seconds)"],
  ["flow-telemetry", "Per-flow telemetry (addresses)", ["", "true", "false"]],
];
const SYS_UPDATE = [
  ["url", "Default channel URL"], ["public-key", "Signing key"],
  // Typed rather than picked on purpose: the channel to use may be the one
  // about to be defined in the list below, and a picker of what exists cannot
  // say what is about to.
  ["channel", "Active channel"],
];
// One named update channel. Each carries its OWN signing key — a channel is
// only as trustworthy as the key that vouches for it.
const UPDATE_CHANNEL = [
  ["url", "Channel URL"], ["public-key", "Signing key"],{entitlement_field}
];


// cake and fq_codel have different knobs, and the appliance refuses the other
// one's — so the form asks for the ones that belong to what was chosen.
const QOS_FORM = {{
  essential: ["discipline"],
  byValue: {{
    key: "discipline",
    map: {{
      cake: ["bandwidth", "rtt", "nat", "ack-filter", "diffserv"],
      fq_codel: ["target", "interval", "limit"],
    }},
  }},
}};

const QOS = [
  ["#", "The link"],
  ["discipline", "Discipline", ["", "cake", "fq_codel"]],
  ["bandwidth", "Bandwidth"],
  ["rtt", "RTT profile",
    ["", "datacentre", "lan", "metro", "regional", "internet", "oceanic",
     "satellite", "interplanetary"]],
  ["#", "What it knows about the traffic"],
  ["nat", "NAT-aware", ["", "true", "false"]],
  ["ack-filter", "ACK filter", ["", "true", "false"]],
  ["diffserv", "Diffserv",
    ["", "besteffort", "precedence", "diffserv3", "diffserv4", "diffserv8"]],
  ["#", "The queue itself"],
  // No "(ms)" on either label: the value carries its own unit — `5ms`, `100us`
  // — because tc does, and a label naming one unit beside a box that takes
  // several is the console telling the operator something untrue.
  ["target", "Target"], ["interval", "Interval"], ["limit", "Queue limit"],
];

async function refreshQos() {{
  const ls = await leaves();
  const ifaces = [...new Set(
    ls.filter((l) => l.path[0] === "interface" && l.path.length > 1)
      .map((l) => l.path[1])
  )].sort();
  const sel = $("qosiface");
  const chosen = sel.value || ifaces[0] || "";
  sel.textContent = "";
  for (const n of ifaces) sel.append(el("option", {{ value: n, text: n }}));
  if (chosen) sel.value = chosen;

  const current = {{}};
  for (const l of ls) {{
    if (l.node === `interface ${{chosen}} qos`) current[l.path[l.path.length - 1]] = l.value;
  }}
  settingsPanel(
    "qosform", QOS, current,
    `interface ${{chosen}} qos`, `Shaping on ${{chosen || "an interface"}}`,
    QOS_FORM,
  );
  await showInto("qosshow", "/api/v1/show/interfaces");
}}

async function refreshWan() {{
  const ls = await leaves();
  const under = (node) => fieldsOf(ls, node);
  settingsPanel("wan-mode", WAN_MODE, under("multiwan"), "multiwan", "Multi-WAN mode");
  renderObjects({{
    listId: "wanlist", form: FORMS.uplink, required: "gateway", toggleId: "togglewan", toggleLabel: "New uplink", addId: "addwanpanel", noun: "Uplink",
    fields: WAN_UPLINK, nameHint: "wan0",
    path: (n) => `multiwan uplink ${{n}}`,
    rows: entriesUnder(ls, ["multiwan", "uplink"]),
    // An uplink with no check is assumed up — which is exactly the case where a
    // failover does not happen when it should, so it is said on the card.
    badge: (r) => r.check ? {{ text: "checked" }} : {{ text: "assumed up", cls: "warn" }},
    empty: "No uplinks configured.",
    emptyHint: "Two or more uplinks allow failover or load sharing; each needs a target to probe.",
  }});
  // There is no `show multiwan`; what an operator actually needs to see is
  // which uplink the routing table is using right now, which is the same
  // question `show ip route` answers — and the caption says so, so nobody
  // wonders why this pane looks like the routing table.
  renderObjects({{
    listId: "wanpolicylist", required: "uplink", toggleId: "togglewanpolicy",
    toggleLabel: "New policy", addId: "addwanpolicypanel", noun: "Steering policy",
    fields: WAN_POLICY, nameHint: "voip",
    path: (n) => `multiwan policy ${{n}}`,
    rows: entriesUnder(ls, ["multiwan", "policy"]),
    badge: (r) => r.uplink ? {{ text: String(r.uplink).split(",")[0] + " first" }}
                           : {{ text: "no uplink", cls: "warn" }},
    empty: "No steering policies — every uplink carries whatever failover gives it.",
  }});
  // What each uplink is measuring, and where steering is sending traffic. The
  // route table alone cannot show either.
  await showInto("wanshow", "/api/v1/show/multiwan");
}}

async function refreshOpenconnect() {{
  const ls = await leaves();
  const server = {{}};
  for (const l of ls) {{
    if (l.node === "vpn openconnect") server[l.path[l.path.length - 1]] = l.value;
  }}
  settingsPanel("oc-server", OC_SERVER, server, "vpn openconnect", "OpenConnect server");
  renderObjects({{
    listId: "oculist", form: FORMS.ocUser, required: "password", toggleId: "toggleocuser", toggleLabel: "New account", addId: "addocuserpanel", noun: "Account",
    fields: OC_USER, nameHint: "alice",
    path: (n) => `vpn openconnect user ${{n}}`,
    rows: entriesUnder(ls, ["vpn", "openconnect", "user"]),
    empty: "No accounts configured — nobody can connect.",
  }});
  await showInto("ocshow", "/api/v1/show/vpn");
}}

// Which named list a picker is on: the one chosen, or a name typed beside it for
// one that does not exist yet — a list is only real once it has a rule, so the
// name has to exist somewhere before that rule can be written.
function chosenName(pickId, newId, names) {{
  const typed = newId ? ($(newId).value || "").trim() : "";
  if (typed) return typed;
  const pick = $(pickId);
  // A stale option is not a parent after deletion/discard. Resolve against the
  // freshly read/staged vocabulary before rebuilding the picker and form.
  return names.some((n) => n.name === pick.value) ? pick.value : (names[0] && names[0].name) || "";
}}

function fillPicker(pickId, names, current) {{
  const pick = $(pickId);
  pick.textContent = "";
  for (const n of names) {{
    const o = el("option", {{ value: n.name, text: n.name }});
    if (n.name === current) o.setAttribute("selected", "selected");
    pick.append(o);
  }}
  if (!names.length) pick.append(el("option", {{ value: "", text: "(none yet)" }}));
}}

async function refreshRoutePolicy(localContext = false) {{
  // A parent picker/name changes only this draft's context. Rebind from the
  // actual last read synchronously: awaiting another read leaves the previous
  // parent's New handler briefly usable. Explicit Refresh still fetches anew.
  const ls = localContext ? lastLeaves : await leaves();
  markTabs("routepolicy", ls);

  renderObjects({{
    listId: "pbrlist", required: "table", toggleId: "togglepbr",
    toggleLabel: "New rule", addId: "addpbrpanel", noun: "Policy route",
    fields: PBR, nameHint: "guests-out",
    path: (n) => `policy route ${{n}}`,
    rows: entriesUnder(ls, ["policy", "route"]),
    badge: (r) => r.table ? {{ text: "table " + r.table }}
                          : {{ text: "no table", cls: "warn" }},
    empty: "No policy routes configured.",
  }});
  if (currentTab("routepolicy") === "pbr") await showInto("show-pbr", "/api/v1/show/policy/route");

  const lists = entriesWithStaged(entriesUnder(ls, ["policy", "prefix-list"]), ["policy", "prefix-list"]);
  const list = chosenName("pllist-pick", "plnew", lists);
  fillPicker("pllist-pick", lists, list);
  renderObjects({{
    listId: "pllist", required: "prefix",
    toggleId: "togglepl", toggleLabel: "New rule",
    addId: "addplpanel", unavailable: list ? "" : "Select or name a prefix list first.", parentFocusId: "plnew", noun: "Rule",
    refreshDraft: () => refreshRoutePolicy(true),
    fields: PLIST_RULE, nameHint: "10", nameLabel: "Sequence", nameBounds: [0, 4294967295],
    nameHelp: "Rules are evaluated in ascending sequence order.",
    // The rule's *name* is its sequence number, which is what orders them.
    path: (seq) => `policy prefix-list ${{list}} rule ${{seq}}`,
    rows: list ? entriesUnder(ls, ["policy", "prefix-list", list, "rule"]) : [],
    badge: (r) => ({{ text: "seq " + r.name }}),
    empty: list ? "No rules in " + list + " yet."
                : "Type a name beside the picker to start a list.",
  }});

  const maps = entriesWithStaged(entriesUnder(ls, ["policy", "route-map"]), ["policy", "route-map"]);
  const map = chosenName("rmlist-pick", "rmnew", maps);
  fillPicker("rmlist-pick", maps, map);
  // With no map chosen the path has a hole in it, and `set policy route-map
  // default permit` is a command the appliance can only refuse.
  if (map) {{
    settingsPanel("rmglobal", RMAP, fieldsOf(ls, "policy route-map " + map),
                  "policy route-map " + map, "Route map " + map);
  }} else {{
    $("rmglobal").textContent = "";
    $("rmglobal").append(el("p", {{ class: "sub", text:
      "Name a map beside the picker first — a map has to exist before it has settings." }}));
  }}
  renderObjects({{
    listId: "rmlist", required: "action",
    toggleId: "togglerm", toggleLabel: "New rule",
    addId: "addrmpanel", unavailable: map ? "" : "Select or name a route map first.", parentFocusId: "rmnew", noun: "Rule",
    refreshDraft: () => refreshRoutePolicy(true),
    fields: RMAP_RULE, nameHint: "10", nameLabel: "Sequence", nameBounds: [0, 4294967295],
    nameHelp: "Rules are evaluated in ascending sequence order.",
    path: (seq) => `policy route-map ${{map}} rule ${{seq}}`,
    rows: map ? entriesUnder(ls, ["policy", "route-map", map, "rule"]) : [],
    badge: (r) => r.action ? {{ text: r.action, cls: r.action === "deny" ? "drop" : "accept" }}
                           : {{ text: "no action", cls: "warn" }},
    empty: map ? "No rules in " + map + " yet."
               : "Type a name beside the picker to start a map.",
  }});
}}

async function refreshSystem() {{
  void management.updates.refresh();
  const ls = await leaves();
  const under = (node) => fieldsOf(ls, node);
  settingsPanel("sys-ident", SYS_IDENT, under("system"), "system", "Identity", FORMS.identity);
  renderObjects({{
    listId: "sysctllist", addId: "addsysctlpanel",
    toggleId: "togglesysctl", toggleLabel: "New",
    noun: "Parameter", required: "value",
    fields: SYSCTL, nameHint: "net.ipv4.ip_nonlocal_bind",
    path: (n) => `system sysctl ${{n}}`,
    rows: entriesUnder(ls, ["system", "sysctl"]),
    empty: "No kernel parameters set.",
  }});
  settingsPanel("sys-fleet", SYS_FLEET, under("fleet"), "fleet", "Fleet enrollment", FORMS.fleet);
  $("disconnect-fleet").disabled = !mayWrite() || !under("fleet")["controller-url"];
  $("disconnect-fleet").onclick = () => stage("Disconnect fleet", ["delete fleet"]);
  settingsPanel("sys-update", SYS_UPDATE, under("update"), "update", "Update channel");
  renderObjects({{
    listId: "upchanlist", required: "url", toggleId: "toggleupchan",
    toggleLabel: "New channel", addId: "addupchanpanel", noun: "Channel",
    fields: UPDATE_CHANNEL, nameHint: "{edition}",
    path: (n) => `update channel ${{n}}`,
    rows: entriesUnder(ls, ["update", "channel"]),
    // What matters at a glance: whether this channel is the active one, and
    // whether it can work at all. A key is never a badge.
    badge: (r) => !r.url ? {{ text: "no URL", cls: "warn" }}
      : (fieldsOf(ls, "update").channel === r.name ? {{ text: "active" }}
                                                   : {{ text: "available" }}),
    empty: "No named channels — the default URL above is the channel.",
  }});{subscription_show}
  await showInto("sysshow", "/api/v1/show/version");
}}

// The routing section, all of it. One reader for ten protocols, because the
// alternative — a view per protocol — is how BGP ended up looking like a
// different product from the six interior protocols beside it.
// The bridge's objects: ports, VIDs, services, the attachments that join
// customers to them, and SPBV addresses.
function renderSpb(ls) {{
  renderObjects({{
    listId: "spbiflist", allowBare: true, toggleId: "togglespbif",
    toggleLabel: "New port", addId: "addspbifpanel", noun: "Port",
    fields: SPB_PORT, nameHint: "eth2", nameLabel: "Interface",
    nameHelp: "A declared interface with no zone that is not an IS-IS interface.",
    path: (n) => `protocols spb interface ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "spb", "interface"]),
    badge: (r) => ({{ text: "metric " + (r.metric || "10") }}),
    empty: "No SPB ports configured.",
  }});
  renderObjects({{
    listId: "spbvidlist", required: "mode", toggleId: "togglespbvid",
    toggleLabel: "New VID", addId: "addspbvidpanel", noun: "VID",
    fields: SPB_VID, nameHint: "4051", nameLabel: "VID", nameBounds: [1, 4094],
    path: (n) => `protocols spb bvid ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "spb", "bvid"]),
    badge: (r) => r.mode ? {{ text: r.mode }} : {{ text: "no mode", cls: "warn" }},
    empty: "No SPB VIDs configured.",
  }});
  renderObjects({{
    listId: "spbsvclist", required: "bvid", toggleId: "togglespbsvc",
    toggleLabel: "New service", addId: "addspbsvcpanel", noun: "Service",
    fields: SPB_SERVICE, nameHint: "10000", nameLabel: "I-SID", nameBounds: [1, 16777215],
    path: (n) => `protocols spb service ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "spb", "service"]),
    badge: (r) => r.bvid ? {{ text: "B-VID " + r.bvid }} : {{ text: "no B-VID", cls: "warn" }},
    empty: "No I-SID services configured.",
  }});

  // Attachments belong to a service or an SPBV VID, so that is picked once in
  // the toolbar, as a WireGuard peer's interface is.
  const sel = $("spbattachon");
  const chosen = sel.value;
  const targets = spbAttachTargets(ls);
  sel.textContent = "";
  for (const t of targets) {{
    const o = el("option", {{ value: t.value, text: t.text }});
    if (t.value === chosen) o.setAttribute("selected", "selected");
    sel.append(o);
  }}
  const target = sel.value || (targets[0] && targets[0].value) || "";
  renderObjects({{
    listId: "spbattlist", allowBare: true, toggleId: "togglespbatt",
    toggleLabel: "New attachment", addId: "addspbattpanel", noun: "Attachment",
    unavailable: target ? "" : "Add a service or an SPBV VID first.", parentFocusId: "spbattachon",
    fields: SPB_ATTACHMENT, nameHint: "eth3", nameLabel: "Interface",
    nameHelp: "A customer-facing interface with no zone; set a VID to attach one VLAN on it.",
    // Asked with a placeholder — by the settings catalogue, or to build the
    // form — it answers with the shape rather than whichever service the
    // toolbar has picked, so the catalogue does not depend on what is seeded.
    path: (n) => `protocols spb ${{String(n).startsWith("<") ? "service <isid>" : target}} attachment ${{n}}`,
    rows: target ? spbAttachments(ls, target) : [],
    badge: (r) => r.vid && r.vid !== "0" ? {{ text: "VLAN " + r.vid }} : {{ text: "whole port" }},
    empty: target ? "Nothing attached to " + sel.selectedOptions[0].text + "." : "Add a service or an SPBV VID first.",
  }});

  renderObjects({{
    listId: "spbmaclist", required: "vid", toggleId: "togglespbmac",
    toggleLabel: "New address", addId: "addspbmacpanel", noun: "Address",
    fields: SPB_MAC, nameHint: "01:00:5e:00:00:01", nameLabel: "MAC address",
    path: (n) => `protocols spb spbv-mac ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "spb", "spbv-mac"]),
    badge: (r) => r.vid ? {{ text: "VID " + r.vid }} : {{ text: "no VID", cls: "warn" }},
    empty: "No SPBV addresses configured.",
  }});
}}

async function refreshRouting() {{
  const ls = await leaves();
  const tab = currentTab("routing");
  markTabs("routing", ls);

  // Every protocol's settings mask, filled whether or not it is the open tab:
  // the marks on the strip are what tell an operator which protocols are
  // running, and they come from the same read.
  for (const [box, fields, path, label, shape] of [
    ["igp-ospf", IGP_OSPF, "protocols ospf", "OSPFv2"],
    ["igp-ospf3", IGP_OSPF3, "protocols ospf3", "OSPFv3"],
    ["igp-isis", IGP_ISIS, "protocols isis", "IS-IS"],
    ["igp-spb", IGP_SPB, "protocols spb", "SPB"],
    ["igp-rip", IGP_RIP, "protocols rip", "RIP"],
    ["igp-ripng", IGP_RIPNG, "protocols ripng", "RIPng"],
    ["igp-babel", IGP_BABEL, "protocols babel", "Babel"],
    ["igp-bfd", IGP_BFD, "protocols bfd", "BFD"],
    ["bgpglobal", BGP_GLOBAL, "protocols bgp", "BGP router settings"],
    ["mcastform", MULTICAST, "protocols multicast", "Multicast routing"],
    // Both halves write under `protocols`, and their keys carry which half —
    // `import bgp`, `export kernel` — so one panel is one node.
    ["redistfilters", REDIST_FILTERS, "protocols", "Route filters", REDIST_FILTER_TABLE],
  ]) {{
    settingsPanel(box, fields, fieldsOf(ls, path), path, label, shape);
  }}

  renderObjects({{
    listId: "babeliflist", required: "rxcost", toggleId: "togglebabelif",
    toggleLabel: "New link cost", addId: "addbabelifpanel", noun: "Link cost",
    fields: BABEL_LINK, nameHint: "eth2", nameLabel: "Interface",
    nameHelp: "Babel runs on it. Reset the cost here, or take the link off Babel in the list above.",
    path: (n) => `protocols babel interface ${{n}}`,
    off: (r) => ({{ label: "Reset",
                   lines: [`delete protocols babel interface ${{r.name}} rxcost`] }}),
    rows: entriesUnder(ls, ["protocols", "babel", "interface"]),
    badge: (r) => ({{ text: "cost " + r.rxcost }}),
    empty: "Every link has the default cost of 256.",
  }});

  // The two protocols that have objects as well as settings.
  renderObjects({{
    listId: "routelist", form: FORMS.route, required: "via",
    toggleId: "toggleroute", toggleLabel: "New", addId: "addroutepanel", noun: "Route",
    fields: ROUTE, nameHint: "0.0.0.0/0", nameLabel: "Destination prefix",
    nameHelp: "IPv4 or IPv6 network in CIDR notation.",
    path: (n) => `protocols static ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "static"]),
    badge: (r) => r.via ? {{ text: "via " + r.via }} : {{ text: "no next hop", cls: "warn" }},
    empty: "No static routes configured.",
    emptyHint: "Only for a network behind another router, or a default route the uplink does not announce.",
    emptyAction: "Add a static route",
  }});
  renderObjects({{
    listId: "bgplist", form: FORMS.bgpNeighbour, required: "remote-as",
    toggleId: "togglebgp", toggleLabel: "New neighbour", addId: "addbgppanel", noun: "Neighbour",
    fields: BGP_NEIGHBOR, nameHint: "192.0.2.2", nameLabel: "Neighbour IP address",
    path: (n) => `protocols bgp neighbor ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "bgp", "neighbor"]),
    // A neighbour without a remote AS is not yet a session, and saying so is
    // more useful than showing an empty column.
    badge: (r) => r["remote-as"] ? {{ text: "AS " + r["remote-as"] }}
                                 : {{ text: "incomplete", cls: "warn" }},
    empty: "No BGP neighbours configured.",
  }});
  renderObjects({{
    listId: "agglist", toggleId: "toggleagg", toggleLabel: "New aggregate",
    addId: "addaggpanel", noun: "Aggregate",
    fields: BGP_AGGREGATE, nameHint: "10.0.0.0/8", nameLabel: "Aggregate prefix",
    path: (n) => `protocols bgp aggregate ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "bgp", "aggregate"]),
    badge: (r) => r["summary-only"] === "true"
      ? {{ text: "specifics suppressed" }} : {{ text: "specifics kept" }},
    empty: "No aggregates configured.",
  }});
  renderObjects({{
    listId: "roalist", required: "origin-as", toggleId: "toggleroa",
    toggleLabel: "New authorisation", addId: "addroapanel", noun: "Authorisation",
    fields: BGP_ROA, nameHint: "192.0.2.0/24", nameLabel: "Authorised prefix",
    path: (n) => `protocols bgp roa ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "bgp", "roa"]),
    badge: (r) => r["origin-as"] ? {{ text: "AS " + r["origin-as"] }}
                                 : {{ text: "no origin", cls: "warn" }},
    empty: "No local authorisations.",
  }});
  renderObjects({{
    listId: "mcastiflist", required: "role", toggleId: "togglemcastif",
    toggleLabel: "New", addId: "addmcastifpanel", noun: "Interface",
    fields: MULTICAST_IFACE, nameHint: "eth0",
    path: (n) => `protocols multicast interface ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "multicast", "interface"]),
    badge: (r) => r.role ? {{ text: r.role }} : {{ text: "no role", cls: "warn" }},
    empty: "No multicast interfaces configured.",
  }});
  renderObjects({{
    listId: "vrflist", required: "table", toggleId: "togglevrf",
    toggleLabel: "New VRF", addId: "addvrfpanel", noun: "VRF",
    fields: VRF, nameHint: "tenant-a",
    path: (n) => `protocols vrf ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "vrf"]),
    badge: (r) => r.table ? {{ text: "table " + r.table }}
                          : {{ text: "no table", cls: "warn" }},
    empty: "No VRFs configured.",
  }});
  renderSpb(ls);

  // Only the open protocol is asked what it is doing. Ten `show` calls to fill
  // panes nobody is looking at is a page that takes a second to open for
  // nothing, and each of these crosses to the routing daemon.
  const LIVE = {{
    static: [["routeshow", "/api/v1/show/ip/route/static"]],
    bgp: [["bgpshow", "/api/v1/show/ip/bgp/summary"],
          ["bgproutes", "/api/v1/show/ip/bgp/routes"]],
    ospf: [["show-ospf", "/api/v1/show/ip/ospf/neighbors"]],
    ospf3: [["show-ospf3", "/api/v1/show/ip/ospf3/neighbors"]],
    isis: [["show-isis", "/api/v1/show/isis/neighbors"]],
    spb: [["show-spb", "/api/v1/show/spb"],
          ["show-spb-adj", "/api/v1/show/spb/adjacency"],
          ["show-spb-fdb", "/api/v1/show/spb/fdb"]],
    rip: [["show-rip", "/api/v1/show/ip/rip"]],
    ripng: [["show-ripng", "/api/v1/show/ipv6/ripng"]],
    babel: [["show-babel", "/api/v1/show/babel/neighbors"]],
    bfd: [["show-bfd", "/api/v1/show/bfd"]],
    multicast: [["show-multicast", "/api/v1/show/multicast"]],
    vrf: [["show-vrf", "/api/v1/show/vrf"]],
    filters: [["filtershow", "/api/v1/show/ip/route"]],
    table: [["igpshow", "/api/v1/show/ip/route"]],
  }};
  await Promise.all((LIVE[tab] || []).map(([boxId, path]) => showInto(boxId, path)));
}}

async function refreshServices() {{
  const ls = await leaves();
  const under = (node) => fieldsOf(ls, node);
  const flat = [
    ["svc-dns", SVC_DNS, "services dns", "DNS resolver"],
    ["svc-ntp", SVC_NTP, "services ntp", "NTP"],
    ["svc-ssh", SVC_SSH, "services ssh", "SSH access"],
    ["svc-web", SVC_WEB, "services web", "Web console", FORMS.webConsole],
    ["svc-snmp", SVC_SNMP, "services snmp", "SNMP"],
    ["svc-lldp", SVC_LLDP, "services lldp", "LLDP"],
    ["svc-mdns", SVC_MDNS, "services mdns", "mDNS reflector"],
    ["svc-dyndns", SVC_DYNDNS, "services dyndns", "Dynamic DNS"],
    ["svc-dhcprelay", SVC_DHCPRELAY, "services dhcp-relay", "DHCP relay"],
    ["svc-pppoeserver", SVC_PPPOE_SERVER, "services pppoe-server", "PPPoE server"],
    ["svc-portal", SVC_PORTAL, "services portal", "Captive portal"],
    ["svc-portmap", SVC_PORTMAP, "services port-mapping", "Port mapping"],
    ["svc-alerts", SVC_ALERTS, "services alerts", "Alerts"],
    ["svc-alertmail", SVC_ALERTMAIL, "services alerts mail", "Alert mail"],
    ["svc-flow", SVC_FLOW, "services flow-export", "Flow export"],
  ];
  for (const [box, fields, path, label, shape] of flat) {{
    settingsPanel(box, fields, under(path), path, label, shape);
  }}

  renderObjects({{
    listId: "pppoeusers", required: "password", toggleId: "togglepppoeuser",
    toggleLabel: "New subscriber", addId: "addpppoeuserpanel", noun: "Subscriber",
    fields: PPPOE_USER, nameHint: "alice",
    path: (n) => `services pppoe-server user ${{n}}`,
    rows: entriesUnder(ls, ["services", "pppoe-server", "user"]),
    badge: (r) => r.address ? {{ text: r.address }} : {{ text: "from pool" }},
    empty: "No subscribers configured.",
  }});
  renderObjects({{
    listId: "rplist", form: FORMS.reverseProxy, required: "backends", toggleId: "togglerp", toggleLabel: "New frontend", addId: "addrppanel", noun: "Frontend",
    fields: RPROXY, nameHint: "web",
    path: (n) => `services reverse-proxy ${{n}}`,
    rows: entriesUnder(ls, ["services", "reverse-proxy"]),
    badge: (r) => r.certificate ? {{ text: "TLS" }} : r.mode === "tcp" ? {{ text: "TCP" }} : {{ text: "HTTP", cls: "warn" }},
    empty: "No reverse-proxy frontends configured.",
  }});
  renderObjects({{
    listId: "brlist", form: FORMS.relay, required: "port", toggleId: "togglebr", toggleLabel: "New relay", addId: "addbrpanel", noun: "Relay",
    fields: BRELAY, nameHint: "wol",
    path: (n) => `services broadcast-relay ${{n}}`,
    rows: entriesUnder(ls, ["services", "broadcast-relay"]),
    // A relay never emits onto the segment a packet came from, so one interface
    // carries nothing — worth saying on the card rather than at commit.
    badge: (r) => (r.interface || "").trim().split(/\s+/).filter(Boolean).length >= 2
      ? {{ text: "carrying" }}
      : {{ text: "needs two", cls: "warn" }},
    empty: "No broadcast relays configured.",
  }});
  renderObjects({{
    listId: "sllist", form: FORMS.collector, allowBare: true, toggleId: "togglesl", toggleLabel: "New collector", addId: "addslpanel", noun: "Collector",
    fields: SLTARGET, nameHint: "logs.example.net",
    path: (n) => `services syslog target ${{n}}`,
    rows: entriesUnder(ls, ["services", "syslog", "target"]),
    empty: "No syslog collectors configured.",
  }});
  // Only the open tab's daemons are asked, for the same reason the protocols
  // are: three `show` calls to fill panes nobody is looking at.
  if (currentTab("services") === "publishing") {{
    await Promise.all([
      showInto("portalshow", "/api/v1/show/portal"),
      showInto("portmapshow", "/api/v1/show/port-mapping"),
    ]);
  }}
}}

// EVPN. The identity first, then the two object kinds.
// The three that make this box a VTEP lead the mask, and the rest are grouped
// by what they are about. The heading here used to read "More settings", which
// is the name of the *button* that reveals it — a page with a heading and a
// control of the same name says nothing about either and reads as a mistake.
const EVPN = [
  ["vtep-ip", "Tunnel endpoint address"],
  ["underlay-interface", "Underlay link"],
  ["additional-underlay-interface", "Further underlay links", null, "each"],
  ["encapsulation", "Encapsulation", ["", "vxlan", "geneve"]],
  ["#", "The tunnel it builds"],
  ["udp-port", "UDP port"],
  ["mtu", "Underlay MTU"],
  ["#", "SRv6, where the underlay carries segments instead"],
  ["srv6-locator", "SRv6 locator"],
  ["srv6-source", "SRv6 source address"],
  ["srv6-peer", "Accept decap from", null, "each"],
];
const EVPN_INSTANCE = [
  ["evi", "Instance id"],
  ["vni", "VNI"],
  ["interface", "Ports on this segment", null, "each"],
  ["#", "Route policy"],
  ["rd", "Route distinguisher"],
  ["rt-import", "Import targets", null, "each"],
  ["rt-export", "Export targets", null, "each"],
  ["advertise-mac", "Announce these MACs", null, "each"],
];
const EVPN_IPVRF = [
  ["l3-vni", "L3 VNI"],
  ["advertise-prefix", "Originate these prefixes", null, "each"],
  ["#", "Route policy"],
  ["rd", "Route distinguisher"],
  ["rt-import", "Import targets", null, "each"],
  ["rt-export", "Export targets", null, "each"],
  ["router-mac", "Router MAC"],
];

// Registration with a fabric controller. Whom to ask and as whom; what is
// registered is the box identity above.
const EVPN_FABRIC = [
  ["controller", "Controller endpoints", null, "each"],
  ["host-id", "Fabric host id"],
  ["ca-certificate", "Controller CA file"],
  ["client-certificate", "Client certificate file"],
  ["client-key", "Private client key file"],
  ["server-name", "Controller certificate name"],
  ["reassert-interval", "Re-register every (seconds)"],
];

async function refreshEvpn() {{
  const ls = await leaves();
  settingsPanel("evpnform", EVPN, fieldsOf(ls, "evpn"), "evpn", "This box");
  settingsPanel("evpn-fabric", EVPN_FABRIC, fieldsOf(ls, "fabric"), "fabric", "Fabric controller", FORMS.fabric);
  void showInto("fabricshow", "/api/v1/show/fabric");
  renderObjects({{
    listId: "evilist", toggleId: "toggleevi", toggleLabel: "New segment",
    addId: "addevipanel", noun: "Segment", fields: EVPN_INSTANCE, nameHint: "tenant-a",
    path: (n) => `evpn instance ${{n}}`,
    rows: entriesUnder(ls, ["evpn", "instance"]),
  }});
  renderObjects({{
    listId: "ipvrflist", toggleId: "toggleipvrf", toggleLabel: "New tenant",
    addId: "addipvrfpanel", noun: "Tenant", fields: EVPN_IPVRF, nameHint: "blue",
    path: (n) => `evpn ip-vrf ${{n}}`,
    rows: entriesUnder(ls, ["evpn", "ip-vrf"]),
  }});
}}

async function refreshHa() {{
  // The forms before the list of groups: rendering it makes its "New" live, and
  // what is drawn above it afterwards would move the button from under the pointer.
  const ls = await leaves();
  // The pair's own settings live under `system`, one level, so they are read
  // the same way BGP's router settings are rather than as objects with names.
  const under = (node) => fieldsOf(ls, node);
  settingsPanel("haform", HA, under("system ha"), "system ha", "HA", FORMS.ha);
  settingsPanel("hawitnessform", HA_WITNESS, under("system ha-witness"),
                "system ha-witness", "Independent witness", FORMS.haWitness);
  settingsPanel(
    "configsyncform", CONFIG_SYNC, under("system config-sync"),
    "system config-sync", "Configuration sync",
  );
  settingsPanel(
    "conntracksyncform", CONNTRACK_SYNC, under("system conntrack-sync"),
    "system conntrack-sync", "Connection sync",
  );
  renderObjects({{
    listId: "vrrplist", form: FORMS.vrrp, required: "virtual-address", toggleId: "togglevrrp", toggleLabel: "New", addId: "addvrrppanel", noun: "Group",
    fields: VRRP, nameHint: "wan-vip",
    path: (n) => `protocols vrrp ${{n}}`,
    rows: entriesUnder(ls, ["protocols", "vrrp"]),
    // The priority is what decides who holds the address, so it is the badge —
    // and a group without a virtual address holds nothing at all.
    badge: (r) => r["virtual-address"]
      ? {{ text: "prio " + (r.priority || "100") }}
      : {{ text: "no address", cls: "warn" }},
    empty: "No virtual router groups configured.",
  }});
  await showInto("vrrpshow", "/api/v1/show/vrrp");
}}

// The interface list comes from the config, so the picker offers the interfaces
// this appliance knows rather than whatever the kernel happens to have.
// The interface picker is the capture's, for the same reason: a link that is
// not in the configuration is not one the data plane has an answer about.
async function refreshTrace() {{
  const ls = await leaves();
  const names = [...new Set(ls.filter((l) => l.path[0] === "interface").map((l) => l.path[1]))];
  // One link stands for all sessions of a server.
  if (ls.some((l) => l.node === "vpn openconnect")) names.push("vpn00");
  if (ls.some((l) => l.node === "services pppoe-server")) names.push("sub0");
  const sel = $("tr-iface");
  const chosen = sel.value;
  sel.textContent = "";
  for (const n of names.sort()) {{
    const o = el("option", {{ value: n, text: n }});
    if (n === chosen) o.setAttribute("selected", "selected");
    sel.append(o);
  }}
}}

// The answer is drawn as the walk went — one line per stage, then the rules
// that were looked at and passed over, then the verdict and what decided it.
function renderTrace(t) {{
  const lines = t.steps.map((s) => (s.stage + ":").padEnd(10) + " " + s.text);
  if (t.considered.length) {{
    lines.push("", "rules looked at and passed over:");
    for (const c of t.considered) lines.push("  " + c.rule.padEnd(24) + " " + c.outcome);
  }}
  lines.push("", "verdict:   " + t.verdict + " (" + t.decided_by + ")");
  return lines.join("\n");
}}

// ---- firewall log --------------------------------------------------------

// The prefix the journal puts in front of every line: `Sep 06 12:00:01 host
// velstra[9]: `. Split off rather than shown, because a column repeating this
// appliance's own name on every row is a column that earns nothing.
const LOGSTAMP = /^(\w\w\w\s+\d+\s+\d\d:\d\d:\d\d)\s+\S+\s+[^:]+:\s*(.*)$/;
// What the data plane writes when it refuses a packet: a verdict carrying the
// family, then an optional reason word, then an address when the line has one,
// then `key=value` pairs.
const LOGVERDICT = /^(DROP6|DROP|REJECT)\b\s*(.*)$/;
const LOGQUALIFIERS = ["spoofed source", "portal"];
const PROTONAMES = new Map([
  ["1", "icmp"], ["6", "tcp"], ["17", "udp"],
  ["47", "gre"], ["50", "esp"], ["58", "icmpv6"],
]);
// How many rows this page will draw. A week of a busy edge is more lines than a
// browser can lay out, and a table that takes ten seconds to appear is a table
// an operator kills. The rest are not hidden quietly — the count says so, and
// narrowing the period or the search is how you reach them.
const LOGMAX = 500;

let logLines = [];
let logRows = [];
let logSkipped = 0;
let logRead = false;
// Which read the page is waiting for. Changing the period starts a new one, and
// two answers can come back in the other order — a slow week landing after the
// quick quarter-hour that replaced it would leave the table showing what nobody
// asked for.
let logAsked = 0;

function protoName(n) {{
  return PROTONAMES.get(String(n)) || (n ? "proto " + n : "");
}}

// One journal line, split into the parts an operator filters on. A line that
// is not a refusal returns null: `velstra.service` says plenty that is not a
// verdict, and mixing it into a table of verdicts makes both harder to read.
// Nothing is thrown away — `every line` shows the journal as it stands.
function parseLogLine(line) {{
  const stamped = LOGSTAMP.exec(line);
  const at = stamped ? stamped[1] : "";
  const msg = (stamped ? stamped[2] : line).trim();
  const found = LOGVERDICT.exec(msg);
  if (!found) return null;
  let rest = found[2];
  let why = "";
  for (const q of LOGQUALIFIERS) {{
    if (rest.startsWith(q)) {{ why = q; rest = rest.slice(q.length).trim(); }}
  }}
  let source = "";
  const fields = new Map();
  for (const word of rest.split(/\s+/)) {{
    if (!word) continue;
    const eq = word.indexOf("=");
    if (eq > 0) fields.set(word.slice(0, eq), word.slice(eq + 1));
    else if (!source) source = word;
  }}
  return {{
    at,
    text: msg,
    verdict: found[1] === "REJECT" ? "reject" : "drop",
    family: found[1] === "DROP6" ? "IPv6" : "IPv4",
    source,
    proto: fields.get("proto") || "",
    port: fields.get("dport") || "",
    reason: fields.get("reason") || why || "rule",
  }};
}}

// The search matches the whole message rather than a chosen column: an operator
// hunting a host types the address and does not care whether it turned up as
// the source or inside the reason.
function filterLog(rows, needle, verdict) {{
  const q = needle.trim().toLowerCase();
  return rows.filter((r) =>
    (!verdict || r.verdict === verdict) &&
    (!q || (r.at + " " + r.text).toLowerCase().includes(q)));
}}

// From a line to the question it raises. The log records what the data plane
// refused, not which rule refused it — `reason` is a counter's name, and a
// counter is not a rule. So the honest hand-off is the tracer with this line's
// own numbers already in it: pick the link the packet arrived on and the walk
// ends at the same verdict, naming the rule this time.
function explainLine(r) {{
  goto("trace");
  const p = protoName(r.proto);
  const proto = $("tr-proto");
  if ([...proto.options].some((o) => o.value === p)) proto.value = p;
  $("tr-src").value = r.source;
  $("tr-port").value = r.port;
  $("traceout").textContent =
    "Choose the interface this arrived on, then trace.";
}}

// A row in the width the content column actually has. The console lays a view's
// first panel out as a rail, which leaves about six hundred pixels — so what
// belongs together is stacked rather than given a column of its own: the clock
// over the date, the address over what it was carrying. A column an operator
// has to scroll sideways to reach is a column they do not read.
function logRow(r) {{
  const space = r.at.lastIndexOf(" ");
  const carried = [protoName(r.proto), r.port && r.port !== "0" ? r.port : ""]
    .filter(Boolean).join(" ");
  // The family is said only when it is the exception. Writing IPv4 on every one
  // of five hundred rows tells an operator nothing they did not already read
  // off the address.
  const under = [carried, r.family === "IPv6" ? "IPv6" : ""].filter(Boolean).join(" · ");
  const cells = [
    el("td", {{ class: "mark" }}),
    el("td", {{}}, [
      el("span", {{ class: "val", text: space > 0 ? r.at.slice(space + 1) : (r.at || "—") }}),
      el("span", {{ class: "sub", text: space > 0 ? r.at.slice(0, space) : "" }}),
    ]),
    el("td", {{ text: r.verdict === "reject" ? "rejected" : "dropped" }}),
    el("td", {{}}, [
      el("span", {{ class: "val", text: r.source || "any source" }}),
      el("span", {{ class: "sub", text: under || "—" }}),
    ]),
    el("td", {{ text: r.reason }}),
  ];
  const end = el("td", {{ class: "end" }}, [
    el("button", {{
      class: "btn",
      text: "Explain",
      title: "Trace a packet like this one",
      onclick: () => explainLine(r),
    }}),
  ]);
  return el("tr", {{ class: r.verdict }}, [...cells, end]);
}}

function renderLog() {{
  const list = $("loglist");
  const raw = $("lg-show").value === "raw";
  // The heading says what is under it. In `every line` that is the journal,
  // refusals and everything else, and a heading still saying refusals would be
  // the page telling an operator something it can see is not true.
  $("logheading").textContent = raw ? "The journal" : "Refused packets";
  list.textContent = "";
  const needle = $("lg-q").value;
  const shown = filterLog(logRows, needle, $("lg-verdict").value);

  if (raw) {{
    const q = needle.trim().toLowerCase();
    const lines = logLines.filter((l) => !q || l.toLowerCase().includes(q));
    const nothing = logLines.length
      ? "No line matches this search."
      : "Nothing in the journal for this period.";
    list.append(el("pre", {{ class: "out",
      text: lines.length ? lines.slice(-LOGMAX).join("\n") : nothing }}));
    return;
  }}

  if (!shown.length) {{
    list.append(el("p", {{ class: "empty", text: !logRows.length
      ? "Nothing was refused in this period."
      : "No refusal matches this search." }}));
    return;
  }}

  const head = el("tr", {{}}, [
    el("th", {{}}),
    ...["Time", "Verdict", "Source", "Reason"]
      .map((h) => el("th", {{ text: h }})),
    el("th", {{}}),
  ]);
  const tbody = el("tbody", {{}});
  // Newest first: an operator opens a log because something is wrong now.
  for (const r of shown.slice(-LOGMAX).reverse()) tbody.append(logRow(r));
  list.append(el("div", {{ class: "tblwrap" }}, [
    el("table", {{ class: "otbl" }}, [el("thead", {{}}, [head]), tbody]),
  ]));

  const notes = [];
  if (shown.length > LOGMAX) notes.push(
    "Showing the newest " + LOGMAX + " of " + shown.length + " refusals.");
  if (logSkipped) notes.push(logSkipped === 1
    ? "One other line in this period was not a refusal."
    : logSkipped + " other lines in this period were not refusals.");
  if (notes.length) list.append(el("p", {{ class: "lede", text: notes.join(" ") }}));
}}

async function readLog() {{
  const mine = ++logAsked;
  const win = $("lg-window").value;
  const path = win
    ? "/api/v1/show/firewall/log/since/" + encodeURIComponent(win)
    : "/api/v1/show/firewall/log/200";
  $("loglist").textContent = "";
  $("loglist").append(el("p", {{ class: "empty", text: "Reading the journal…" }}));
  try {{
    const body = await text(path);
    if (mine !== logAsked) return;
    logLines = body.split("\n").filter((l) => l.trim() && l !== "-- No entries --");
    logRows = [];
    logSkipped = 0;
    for (const line of logLines) {{
      const r = parseLogLine(line);
      if (r) logRows.push(r); else logSkipped++;
    }}
    logRead = true;
    renderLog();
  }} catch (e) {{
    if (mine !== logAsked) return;
    logRead = false;
    $("loglist").textContent = "";
    $("loglist").append(el("p", {{ class: "empty", text: String(e.message || e) }}));
  }}
}}

// Opening the view reads once. Re-reading is the operator's call — a log that
// reloads under the cursor is a log you cannot read a line of.
async function refreshLog() {{
  if (!logRead) await readLog();
}}

async function refreshCapture() {{
  const ls = await leaves();
  const names = [...new Set(ls.filter((l) => l.path[0] === "interface").map((l) => l.path[1]))];
  const sel = $("cap-iface");
  const chosen = sel.value;
  sel.textContent = "";
  for (const n of names.sort()) {{
    const o = el("option", {{ value: n, text: n }});
    if (n === chosen) o.setAttribute("selected", "selected");
    sel.append(o);
  }}
}}

// The Configuration view is the revision list and nothing else: rolling back is
// a real operation an operator needs, and it stages like every other change.
async function refreshConfig() {{
  const r = $("revtable");
  r.textContent = "";
  r.append(el("tr", {{}}, ["revision", ""].map((h) => el("th", {{ text: h }}))));
  try {{
    const revs = (await text("/api/v1/show/system/commit")).trimEnd().split("\n");
    for (const line of revs) {{
      if (!line.trim()) continue;
      const n = (line.trim().match(/^(\d+)/) || [])[1];
      r.append(el("tr", {{}}, [
        el("td", {{ class: "mono", text: line }}),
        el("td", {{}}, [n === undefined ? el("span", {{}}) : el("button", {{
          class: "btn", text: "Roll back",
          onclick: () => stage("Roll back to revision " + n, ["rollback " + n]),
        }})]),
      ]));
    }}
  }} catch (e) {{
    r.append(el("tr", {{}}, [el("td", {{ colspan: "2", text: String(e.message || e) }})]));
  }}
}}

// ---- stack ---------------------------------------------------------------

// Delivery status is not connectivity, nor proof of bidirectional equality.
// The API reports this member's durable outbox; never infer it from reachable.
function configSyncState(member) {{
  if (member.name === "self") return {{ text: "Local", cls: "", help: "This appliance" }};
  const states = {{
    "in-sync": {{ text: "Delivered", cls: "up", help: "No local changes await delivery to this peer." }},
    "pending": {{ text: "Pending delivery", cls: "warn", help: "Local changes are queued for this peer." }},
    "conflict": {{ text: "Conflict", cls: "warn", help: "Compare member configurations before choosing which change to keep." }},
  }};
  return Object.hasOwn(states, member.sync) ? states[member.sync]
    : {{ text: "Unknown", cls: "warn", help: "Configuration delivery status could not be checked." }};
}}

function configSyncBadge(member) {{
  const state = configSyncState(member);
  return el("span", {{ class: "pill " + state.cls, text: state.text,
    title: state.help, "aria-label": "Configuration: " + state.text }});
}}

function renderConfigSyncNotice(id, members) {{
  const peers = members?.filter((m) => m.name !== "self");
  const message = !peers ? "Configuration delivery is unavailable. Reload to check again."
    : peers.some((m) => m.sync === "conflict")
    ? "Configuration conflict. Compare member configurations in Stack before choosing a revision."
    : peers.some((m) => m.sync === "pending")
    ? "Local changes await peer delivery. See Stack for status."
    : peers.some((m) => m.sync !== "in-sync")
    ? "Configuration delivery is unknown. See Stack for status." : "";
  const note = $(id);
  if (note.textContent !== message) note.textContent = message;
  note.classList.toggle("hidden", !message);
}}

async function refreshStack() {{
  return refreshCluster();
}}

function renderStackMembers(members, failure) {{
  const t = $("stacktable");
  t.textContent = "";
  t.append(el("tr", {{}}, ["member", "hostname", "state", "configuration", ""].map((h) => el("th", {{ text: h }}))));
  if (!members) {{
    renderConfigSyncNotice("stack-sync-note", null);
    t.append(el("tr", {{}}, [el("td", {{ colspan: "5", text: String(failure?.message || failure || "Member status unavailable") }})])); return;
  }}
  renderConfigSyncNotice("stack-sync-note", members);
  for (const m of members) {{
    const isSelf = m.name === "self";
    const name = isSelf ? "" : m.name;
    const select = el("button", {{
      class: "btn" + (target === name ? " primary" : ""),
      text: target === name ? "selected" : "view",
      // Which box is being read is said by the breadcrumb and by the rail's
      // cluster card, so both are re-rendered and neither is written to here.
      // The rate series belongs to the box it was read from: a delta across two
      // appliances is not a rate.
      onclick: () => {{
        target = name; history.clear(); lastCounters = null;
        refresh();
      }},
    }});
    t.append(el("tr", {{}}, [
      el("td", {{ text: isSelf ? "this appliance" : m.name }}),
      el("td", {{ text: m.hostname || "" }}),
      el("td", {{}}, [el("span", {{
        class: "pill " + (m.reachable ? "up" : "down"),
        text: m.reachable ? "reachable" : "unreachable",
      }})]),
      el("td", {{}}, [configSyncBadge(m)]),
      el("td", {{}}, [select]),
    ]));
  }}
  if (members.length === 1) {{
    t.append(el("tr", {{}}, [el("td", {{
      colspan: "5",
      text: "No peers configured — set system config-sync peer <host> to add one.",
    }})]));
  }}
}}

// ---- views ---------------------------------------------------------------

// A minimal inline icon set. The design calls for lucide, which is fetched from
// a CDN — impossible here for the same reason as the fonts — so these are drawn
// in the same 24-unit stroke language rather than left out.
const ICONS = {{
  gauge: '<circle cx="12" cy="12" r="9"/><path d="M12 12 15.5 8.5"/>',
  chip: '<rect x="7" y="7" width="10" height="10" rx="1"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  zones: '<rect x="3" y="4" width="8" height="7" rx="1"/><rect x="13" y="13" width="8" height="7" rx="1"/><path d="M11 7.5h2M11 16.5h2"/>',
  swap: '<path d="M4 8h13l-3-3M20 16H7l3 3"/>',
  route: '<circle cx="6" cy="6" r="2"/><circle cx="18" cy="18" r="2"/><path d="M8 6h6a4 4 0 0 1 0 8H8a4 4 0 0 0 0 8"/>',
  lock: '<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M18 12v4"/>',
  address: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
  layers: '<path d="m12 2 9 5-9 5-9-5 9-5z"/><path d="m3 12 9 5 9-5"/>',
  chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  bug: '<rect x="8" y="8" width="8" height="10" rx="4"/><path d="M8 12H4M20 12h-4M9 8 7 5M15 8l2-3M9 18l-2 3M15 18l2 3"/>',
  pin: '<path d="M12 21s6-5.7 6-10a6 6 0 1 0-12 0c0 4.3 6 10 6 10z"/><circle cx="12" cy="11" r="2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 2.5 15 0 18M12 3c-2.5 2.7-2.5 15 0 18"/>',
  star: '<circle cx="12" cy="12" r="2.5"/><path d="M12 3v6M12 15v6M3 12h6M15 12h6M6.3 6.3l3.5 3.5M14.2 14.2l3.5 3.5M17.7 6.3l-3.5 3.5M9.8 14.2l-3.5 3.5"/>',
  hex: '<path d="m12 2 8 5v10l-8 5-8-5V7z"/><path d="M12 7v10"/>',
  loop: '<path d="M4 12a8 8 0 0 1 8-8 8 8 0 0 1 7 4"/><path d="M20 12a8 8 0 0 1-8 8 8 8 0 0 1-7-4"/><path d="M19 4v4h-4M5 20v-4h4"/>',
  mesh: '<circle cx="6" cy="6" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="6" cy="18" r="2"/><circle cx="18" cy="18" r="2"/><path d="M8 6h8M6 8v8M18 8v8M8 18h8M7.5 7.5l9 9M16.5 7.5l-9 9"/>',
  pulse: '<path d="M2 12h4l2.5-7 4 14L15 12h7"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
  contrast: '<circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor" stroke="none"/>',
}};

// Built by parsing markup rather than `createElementNS`: the HTML parser puts
// `<svg>` in the right namespace by itself, and naming that namespace would put
// an absolute URL in a page whose whole point is that it fetches nothing — a
// self-containment check cannot tell a namespace from a request, and it should
// not have to.
function icon(name) {{
  const box = document.createElement("span");
  box.innerHTML = '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
    (ICONS[name] || ICONS.file) + "</svg>";
  return box.firstChild;
}}

// The editable views, in the order an operator meets them.
const SECTIONS = [
  {{ g: "Overview", i: "gauge", items: [
    {{ v: "dashboard", t: "Dashboard", i: "gauge" }},
    {{ v: "history", t: "History", i: "chart" }},
  ]}},
  {{ g: "Policy", i: "shield", items: [
    {{ v: "rules", t: "Firewall rules", i: "shield" }},
    {{ v: "flows", t: "Live packets", i: "pulse" }},
    {{ v: "trace", t: "Packet trace", i: "search" }},
    {{ v: "log", t: "Firewall log", i: "file" }},
    {{ v: "zones", t: "Zones", i: "zones" }},
    {{ v: "groups", t: "Groups", i: "layers" }},
    {{ v: "nat", t: "NAT", i: "swap" }},
    {{ v: "synproxy", t: "SYN protection", i: "pulse" }},
  ]}},
  {{ g: "Network", i: "address", items: [
    {{ v: "interfaces", t: "Interfaces", i: "address" }},
    // Not `address` again: two pages of a category wearing one glyph is a strip
    // read by position rather than by sight.
    {{ v: "dhcp", t: "DHCP", i: "list" }},
    {{ v: "qos", t: "Traffic shaping", i: "gauge" }},
    {{ v: "lb", t: "Load balancer", i: "swap" }},
  ]}},
  // Everything that decides where a packet goes next, in one place. Static
  // routes, one exterior protocol, six interior ones, the detector they share,
  // the policy that filters between them and the uplink selection on top — an
  // operator chasing a route should not have to know which of those answered.
  // Every protocol is named in the rail: a box that speaks seven of them and
  // shows one is a box an operator will assume cannot do the other six.
  {{ g: "Routing", i: "globe", items: [
    {{ v: "routing", tab: "static", t: "Static routes", i: "pin" }},
    {{ v: "routing", tab: "bgp",    t: "BGP", i: "globe" }},
    {{ v: "routing", tab: "ospf",   t: "OSPFv2", i: "star" }},
    {{ v: "routing", tab: "ospf3",  t: "OSPFv3", i: "star" }},
    {{ v: "routing", tab: "isis",   t: "IS-IS", i: "hex" }},
    {{ v: "routing", tab: "spb",    t: "SPB", i: "layers" }},
    {{ v: "routing", tab: "rip",    t: "RIP", i: "loop" }},
    {{ v: "routing", tab: "ripng",  t: "RIPng", i: "loop" }},
    {{ v: "routing", tab: "babel",  t: "Babel", i: "mesh" }},
    {{ v: "routing", tab: "bfd",    t: "BFD", i: "pulse" }},
    {{ v: "routing", tab: "multicast", t: "Multicast", i: "mesh" }},
    {{ v: "routing", tab: "vrf",    t: "VRFs", i: "zones" }},
    {{ v: "routing", tab: "filters", t: "Route filters", i: "list" }},
    {{ v: "routing", tab: "table",  t: "Routing table", i: "list" }},
    {{ v: "routepolicy", tab: "prefix", t: "Prefix lists", i: "layers" }},
    {{ v: "routepolicy", tab: "maps", t: "Route maps", i: "filter" }},
    {{ v: "routepolicy", tab: "pbr", t: "Policy routing", i: "route" }},
    {{ v: "wan", t: "Multi-WAN", i: "swap" }},
  ]}},
  {{ g: "Security", i: "lock", items: [
    {{ v: "ipsec", t: "IPsec", i: "lock" }},
    {{ v: "wireguard", t: "WireGuard", i: "key" }},
    {{ v: "openconnect", t: "Remote access", i: "lock" }},
    {{ v: "pki", t: "Authorities", i: "lock" }},
    {{ v: "certs", t: "Certificates", i: "file" }},
    {{ v: "ids", t: "Intrusion detection", i: "bug" }},
    {{ v: "capture", t: "Packet capture", i: "search" }},
  ]}},
  {{ g: "Overlay", i: "layers", items: [
    {{ v: "evpn", t: "EVPN", i: "layers" }},
  ]}},
  {{ g: "Services", i: "swap", items: [
    {{ v: "services", tab: "resolution", t: "DNS and time", i: "layers" }},
    {{ v: "services", tab: "management", t: "Management access", i: "key" }},
    {{ v: "services", tab: "addressing", t: "Addressing", i: "address" }},
    {{ v: "services", tab: "publishing", t: "Publishing", i: "swap" }},
    {{ v: "services", tab: "notification", t: "Logging and alerts", i: "bug" }},
  ]}},
  {{ g: "System", i: "chip", items: [
    {{ v: "system", t: "System", i: "gauge" }},
    {{ v: "ha", t: "High availability", i: "layers" }},
    {{ v: "users", t: "Administrators", i: "key" }},
    {{ v: "config", t: "Configuration", i: "file" }},
    {{ v: "stack", t: "Stack", i: "layers" }},
  ]}},
];

// The panes a divided view is made of, and the config node each one owns.
//
// The strip above the heading lists these as ordinary pages of the category, so
// this table is what keeps the two agreeing: one place says what the parts are,
// and a part added here appears there. The name is the name the strip prints —
// a destination has one, and a page that was "Filters" in one table and "Route
// filters" in the other was one page wearing two.
const TABS = {{
  routing: [
    {{ k: "static", t: "Static routes", n: "protocols static" }},
    {{ k: "bgp",    t: "BGP",     n: "protocols bgp" }},
    {{ k: "ospf",   t: "OSPFv2",  n: "protocols ospf" }},
    {{ k: "ospf3",  t: "OSPFv3",  n: "protocols ospf3" }},
    {{ k: "isis",   t: "IS-IS",   n: "protocols isis" }},
    {{ k: "spb",    t: "SPB",     n: "protocols spb" }},
    {{ k: "rip",    t: "RIP",     n: "protocols rip" }},
    {{ k: "ripng",  t: "RIPng",   n: "protocols ripng" }},
    {{ k: "babel",  t: "Babel",   n: "protocols babel" }},
    {{ k: "bfd",    t: "BFD",     n: "protocols bfd" }},
    {{ k: "multicast", t: "Multicast", n: "protocols multicast" }},
    {{ k: "vrf",    t: "VRFs",    n: "protocols vrf" }},
    {{ k: "filters", t: "Route filters", n: ["protocols import", "protocols export"] }},
    {{ k: "table",  t: "Routing table" }},
  ],
  routepolicy: [
    {{ k: "prefix", t: "Prefix lists", n: "policy" }},
    {{ k: "maps",   t: "Route maps" }},
    {{ k: "pbr",    t: "Policy routing" }},
  ],
  services: [
    {{ k: "resolution",   t: "DNS and time" }},
    {{ k: "management",   t: "Management access" }},
    {{ k: "addressing",   t: "Addressing" }},
    {{ k: "publishing",   t: "Publishing" }},
    {{ k: "notification", t: "Logging and alerts" }},
  ],
}};

// Farbe und Symbol der Live-Gruppen. Die Rust-Tabelle, die sie aufzählt, soll
// nichts über ihr Aussehen wissen -- deshalb hier, nach Namen nachgeschlagen.
const NAVMETA = {{
  Firewall:    ["shield"],
  NAT:         ["swap"],
  Network:     ["address"],
  Routing:     ["globe"],
  Security:    ["lock"],
  VPN:         ["key"],
  Diagnostics: ["bug"],
}};

let tabs = {{}};        // view → the tab open in it
const tabMarks = {{}};  // view → the tabs that already carry configuration

function tabsOf(v) {{ return TABS[v] || null; }}
function currentTab(v) {{
  const t = tabsOf(v);
  return t ? (tabs[v] || t[0].k) : null;
}}
// What the rail, the header and the strip all agree the operator is looking at.
function viewKey() {{
  const t = currentTab(view);
  return t ? view + ":" + t : view;
}}

// A divided view shows one of its panes. Which one is a navigation question,
// and it is answered in exactly one place — the strip above the heading, which
// lists this category's pages whether they are separate views or panes of one.
// A second row of buttons saying the same thing was two navigations for one
// decision, and an operator could not tell which of them they were "in".
function renderTabs(v) {{
  const cur = currentTab(v);
  if (!cur) return;
  for (const pane of document.querySelectorAll("#view-" + v + " > .tabpane")) {{
    pane.classList.toggle("hidden", pane.dataset.tab !== cur);
  }}
}}

// Which tabs of a view carry configuration, worked out from the leaves the
// view already fetched — asking the appliance a second time for something it
// just answered is how a console gets slow.
function markTabs(v, ls) {{
  const items = tabsOf(v);
  if (!items) return;
  const marks = new Set();
  for (const it of items) {{
    // A tab may stand for more than one node — the route filters are two — and
    // a mark on either is a mark on the tab.
    const nodes = it.n ? [].concat(it.n) : [];
    if (nodes.some((n) => ls.some((l) => l.node === n))) marks.add(it.k);
  }}
  tabMarks[v] = marks;
  // The marks live on the strip, which is the one navigation there is.
  renderSectionStrip();
}}

function navButton(label, iconName, onclick, key) {{
  const b = el("button", {{ class: "navitem", onclick }});
  b.dataset.key = key;
  b.append(icon(iconName), el("span", {{ text: label }}));
  return b;
}}

// Which section owns a setting. Search is only useful if a hit takes you where
// the thing can be changed, and the path already says which section that is —
// so the mapping lives here rather than being guessed from the words.
// A destination may name a tab (`view:tab`), because a hit on an OSPF setting
// that opened the routing section on whatever tab was last used would have made
// the operator find it a second time.
const OWNERS = [
  [["firewall", "rule"], "rules"],
  [["firewall", "zone"], "zones"],
  [["firewall", "global"], "zones"],
  [["firewall", "group"], "groups"],
  [["firewall", "syn-protect"], "synproxy"],
  [["nat"], "nat"],
  [["protocols", "static"], "routing:static"],
  [["protocols", "bgp"], "routing:bgp"],
  [["protocols", "vrrp"], "ha"],
  [["protocols", "ospf"], "routing:ospf"],
  [["protocols", "ospf3"], "routing:ospf3"],
  [["protocols", "isis"], "routing:isis"],
  [["protocols", "spb"], "routing:spb"],
  [["protocols", "rip"], "routing:rip"],
  [["protocols", "ripng"], "routing:ripng"],
  [["protocols", "babel"], "routing:babel"],
  [["protocols", "bfd"], "routing:bfd"],
  [["policy"], "routepolicy"],
  [["multiwan"], "wan"],
  [["vpn", "ipsec"], "ipsec"],
  [["vpn", "wireguard"], "wireguard"],
  [["vpn", "openconnect"], "openconnect"],
  [["load-balancer"], "lb"],
  [["pki", "ca"], "pki"],
  [["pki", "certificate"], "certs"],
  [["services", "dns"], "services:resolution"],
  [["services", "ntp"], "services:resolution"],
  [["services", "ssh"], "services:management"],
  [["services", "snmp"], "services:management"],
  [["services", "lldp"], "services:management"],
  [["services", "mdns"], "services:addressing"],
  [["services", "dyndns"], "services:addressing"],
  [["services", "dhcp-relay"], "services:addressing"],
  [["services", "pppoe-server"], "services:addressing"],
  [["services", "reverse-proxy"], "services:publishing"],
  [["services", "broadcast-relay"], "services:publishing"],
  [["services", "portal"], "services:publishing"],
  [["services", "port-mapping"], "services:publishing"],
  [["services", "alerts"], "services:notification"],
  [["services", "syslog"], "services:notification"],
  [["system", "login"], "users"],
  [["system", "group"], "users"],
  [["system", "config-sync"], "ha"],
  [["system", "ha"], "ha"],
  [["system", "ha-witness"], "ha"],
  [["system", "conntrack-sync"], "ha"],
  [["system"], "system"],
  [["fleet"], "system"],
  [["fabric"], "evpn"],
  [["update"], "system"],
];

// Open a destination, whether it names a tab or not. One door, so the rail, the
// search results and anything added later cannot open a section differently.
let focusDestination = false;
function goto(key) {{
  focusDestination = true;
  const [v, tab] = String(key).split(":");
  view = v;
  if (tab) tabs[v] = tab;
  panel = null;
  buildNav();
  refresh();
}}

// Every place the palette can take you, flattened from the two registries the
// rail is built from: the editable views in `SECTIONS`, and the live panels in
// `NAV`. Each carries the same `run` the rail's own click does — `goto` for a
// view, the panel swap for a look — so the palette is a second door onto one
// activation, never a parallel one that could drift.
function paletteItems() {{
  const out = [];
  for (const group of SECTIONS) {{
    for (const item of group.items) {{
      const key = item.tab ? item.v + ":" + item.tab : item.v;
      out.push({{ t: item.t, g: group.g, run: () => goto(key) }});
    }}
  }}
  for (const group of NAV) {{
    for (const item of group.items) {{
      out.push({{ t: item.t, g: group.g, run: () => {{ view = "panel"; panel = item; refresh(); }} }});
    }}
  }}
  return out;
}}

let palItems = [];   // what the query currently matches
let palSel = 0;      // the row the arrows and Enter act on

function renderPalette() {{
  const q = $("paletteq").value.trim().toLowerCase();
  const all = paletteItems();
  // Substring over the page's own name and its category — enough to find a page
  // you can name, and nothing an operator has to learn the ranking of.
  palItems = q ? all.filter((e) => (e.t + " " + e.g).toLowerCase().includes(q)) : all;
  // Pages first: a page an operator can name is what they asked for. Then the
  // settings whose label or CLI name mentions the text, each carrying the page
  // it is set on — the answer to "where do I change the MTU?".
  const pages = palItems.length;
  for (const hit of settingHits(q, 24)) {{
    palItems.push({{ t: hit[0], g: settingPlace(hit[1]), path: hit[2], run: () => gotoSetting(hit) }});
  }}
  if (palSel >= palItems.length) palSel = Math.max(0, palItems.length - 1);
  const list = $("palettelist");
  list.textContent = "";
  if (!palItems.length) {{
    list.append(el("div", {{ class: "palempty", text: "No page or setting matches" }}));
    return;
  }}
  palItems.forEach((e, idx) => {{
    if (idx === pages) list.append(el("div", {{ class: "palhead", text: "Settings" }}));
    const b = el("button", {{ class: "palitem" + (e.path ? " setting" : "") + (idx === palSel ? " on" : ""),
                             onclick: () => runPalette(idx) }});
    b.setAttribute("role", "option");
    b.setAttribute("aria-selected", String(idx === palSel));
    b.append(el("span", {{ class: "palt", text: e.t }}));
    if (e.path) b.append(el("span", {{ class: "palp", text: e.path }}));
    b.append(el("span", {{ class: "palg", text: e.g }}));
    list.append(b);
  }});
}}

// ---- finding a setting by name ---------------------------------------------
//
// The catalogue is `[label, page, CLI path]` for every field a mask offers:
// data the build embeds from `settings-index.json`, written out here as a
// literal. It is part of this script on purpose — the page's policy admits
// exactly two script blocks, and a third element to carry data would be one
// more thing that policy has to count.
const SETTINGS = {settings_index};

// The edition that served this page, fixed when the binary was built. The
// masks already differ where the editions do; this lets the browser suite
// measure each console against the settings its edition offers.
const EDITION = "{edition}";

// What a field is for, in the CLI's own words: the description the grammar
// prints at `?`, keyed by the setting's path with every freeform word replaced
// by `*`. Generated at build time from the completion tables, never typed here.
const FIELD_HELP = {field_help};

// A description that only says the label again — "dedicated control
// interface" under a box labelled Dedicated control interface — is a second
// line of the same words. It is left out; the label already said it.
function echoesLabel(help, label) {{
  if (!help) return true;
  const words = (text) => String(text).toLowerCase()
    .replace(/[()]/g, " ").split(/[^a-z0-9:.+-]+/)
    .filter((w) => w && !["the", "a", "an", "this", "of", "for", "secret", "s", "ms"].includes(w));
  const said = new Set(words(label));
  return words(help).every((w) => said.has(w));
}}

// The entry for a field of whatever is being edited. The path carries real
// names — an interface, a neighbour's address, a sequence number — so up to two
// of its words are tried as the wildcard they are in the table.
function fieldHelp(key, path = fieldPath) {{
  const words = (String(path || "").trim() + " " + key).split(" ").filter(Boolean);
  if (FIELD_HELP[words.join(" ")]) return FIELD_HELP[words.join(" ")];
  const last = words.length - 1;
  for (let i = 1; i < last; i++) {{
    const one = words.slice();
    one[i] = "*";
    if (FIELD_HELP[one.join(" ")]) return FIELD_HELP[one.join(" ")];
    for (let j = i + 1; j < last; j++) {{
      const two = one.slice();
      two[j] = "*";
      if (FIELD_HELP[two.join(" ")]) return FIELD_HELP[two.join(" ")];
    }}
  }}
  return "";
}}

// Best first: a label that starts with the text, then one that contains it,
// then one whose CLI name does. Bounded, because a search that answers with
// two hundred rows has not answered.
function settingHits(q, limit) {{
  const text = String(q || "").trim().toLowerCase();
  if (text.length < 2) return [];
  const ranked = [[], [], []];
  for (const entry of SETTINGS) {{
    const label = entry[0].toLowerCase();
    if (label.startsWith(text)) ranked[0].push(entry);
    else if (label.includes(text)) ranked[1].push(entry);
    else if (entry[2].toLowerCase().includes(text)) ranked[2].push(entry);
  }}
  return ranked.flat().slice(0, limit);
}}

// "Network / Interfaces" for a destination key, from the same table the rail
// and the breadcrumb are built from.
function settingPlace(key) {{
  for (const group of SECTIONS) {{
    for (const item of group.items) {{
      if ((item.tab ? item.v + ":" + item.tab : item.v) === key) return group.g + " / " + item.t;
    }}
  }}
  return key;
}}

// Go to the page a setting lives on and put the operator's eyes on it. A
// setting that belongs to an object — a rule's port, a neighbour's AS — only
// exists inside that object's own form, so there the page says where to look
// instead of pretending to have found a field that is not on screen.
async function gotoSetting(hit) {{
  focusDestination = false;
  for (const last of document.querySelectorAll(".field.found")) last.classList.remove("found");
  const [v, tab] = String(hit[1]).split(":");
  view = v;
  if (tab) tabs[v] = tab;
  panel = null;
  buildNav();
  await refresh();
  const visible = (n) => n.getClientRects().length > 0;
  // A field is known by its caption — the words before any "required" mark,
  // and without the unit its box carries — not by everything under it: the
  // line of help below a field is not part of its name.
  const captionOf = (f) => {{
    const first = f.firstElementChild;
    return ((first && first.firstChild && first.firstChild.textContent) || "").trim();
  }};
  const named = (f) => {{
    const caption = captionOf(f);
    return caption && (caption === hit[0] || hit[0].startsWith(caption + " ("));
  }};
  // Only the page's own masks: a field inside a creation drawer or an edit row
  // belongs to an object, and is reached through that object.
  const own = [...document.querySelectorAll("#view-" + v + " .field")]
    .filter((f) => named(f) && !f.closest(".addpanel") && !f.closest(".editrow"));
  let field = own.find(visible);
  if (!field && own.length) {{
    // Folded behind "More settings": unfold that mask rather than report a
    // setting the operator is one click away from.
    const host = own[0].closest(".mask") && own[0].closest(".mask").parentElement;
    const more = host && [...host.querySelectorAll(".maskfoot button")]
      .find((b) => b.textContent === "More settings");
    if (more) more.click();
    field = own.find(visible);
  }}
  if (!field) {{
    window.scrollTo(0, 0);
    banner("“" + hit[0] + "” is set per object on this page — open New, or Edit on " +
           "an existing entry, to find it.", "note");
    return;
  }}
  field.scrollIntoView({{ block: "center" }});
  field.classList.add("found");
  setTimeout(() => field.classList.remove("found"), 2600);
  const control = field.querySelector("input,select,textarea,button");
  if (control) control.focus({{ preventScroll: true }});
}}

function scrollPaletteSel() {{
  const on = $("palettelist").querySelector(".palitem.on");
  if (on) on.scrollIntoView({{ block: "nearest" }});
}}

function runPalette(idx) {{
  const e = palItems[idx];
  if (!e) return;
  closePalette();
  e.run();
}}

function openPalette() {{
  const dlg = $("palette");
  if (dlg.open) return;
  $("paletteq").value = "";
  palSel = 0;
  renderPalette();
  dlg.showModal();
  $("paletteq").focus();
}}

function closePalette() {{
  const dlg = $("palette");
  if (dlg.open) dlg.close();
}}

function sectionFor(path) {{
  // An interface's DHCP block belongs to the DHCP view, not to Interfaces —
  // the more specific owner has to win, so this is checked first.
  if (path[0] === "interface") return path[2] === "dhcp-server" ? "dhcp" : "interfaces";
  for (const [prefix, view] of OWNERS) {{
    if (prefix.every((p, i) => path[i] === p)) return view;
  }}
  return null;
}}

// Searching the configuration, not the section names: an operator looking for
// an address or a port number is looking for the object that mentions it, and
// they will not know which section that turned out to be.
let searchIndex = [];
let searchGeneration = 0;

async function buildSearchIndex() {{
  const generation = ++searchGeneration;
  const member = target;
  const ls = await leaves();
  if (generation !== searchGeneration || !token || member !== target) return;
  const seen = new Set();
  searchIndex = [];
  for (const l of ls) {{
    const view = sectionFor(l.path);
    if (!view) continue;
    // One entry per object, not per setting: twelve hits for one rule is a
    // list nobody reads.
    const label = l.path.slice(0, l.path[0] === "interface" ? 2 : 3).join(" ");
    const key = view + "|" + label;
    const haystack = (l.path.join(" ") + " " + l.value).toLowerCase();
    const existing = seen.has(key) ? searchIndex.find((e) => e.key === key) : null;
    if (existing) {{ existing.hay += " " + haystack; continue; }}
    seen.add(key);
    searchIndex.push({{ key, view, label, hay: haystack }});
  }}
  // The same reading feeds the first-steps list — it is taken at sign-in and
  // after every apply, which is exactly when that list can have changed, and
  // costs the appliance no request of its own.
  setupSteps = configReadable && !member ? setupFrom(ls) : [];
  renderSetup();
}}

// What the configuration calls each link — its zone and its description — for
// the dashboard, which otherwise knows a link only by its kernel name. Read
// off the last configuration reading; it asks the appliance nothing.
function linkMeta() {{
  const out = {{}};
  for (const l of lastLeaves) {{
    if (l.path[0] !== "interface" || !l.path[1]) continue;
    if (l.path[2] !== "zone" && l.path[2] !== "description") continue;
    (out[l.path[1]] = out[l.path[1]] || {{}})[l.path[2]] = l.value;
  }}
  return out;
}}

// ---- first steps ------------------------------------------------------------
//
// Each step is a fact about the configuration, never a flag somebody ticks: a
// step is done because the appliance has the setting, and undone again if it is
// removed. Required steps are the ones without which the box is not safely in
// service; the rest are recommended, said as such, and never nag — once the
// required ones are done the list folds to one quiet line.
let setupSteps = [];

function setupFrom(ls) {{
  const has = (...prefix) => ls.some((l) => prefix.every((p, i) => l.path[i] === p));
  // An interface enslaved to a bridge or a bond is placed by its master, not by
  // a zone of its own; counting it as unfinished would be a step nobody can
  // finish.
  const links = new Map();
  const members = new Set();
  for (const l of ls) {{
    if (l.path[0] !== "interface" || !l.path[1]) continue;
    if (!links.has(l.path[1])) links.set(l.path[1], false);
    if (l.path[2] === "zone" && l.value) links.set(l.path[1], true);
    if (/^members?$/.test(l.path[l.path.length - 1])) {{
      for (const name of String(l.value).split(",")) members.add(name.trim());
    }}
  }}
  const zoned = [...links.values()].filter(Boolean).length;
  const unzoned = [...links].filter(([name, zone]) => !zone && !members.has(name)).length;
  return [
    {{
      title: "Create an administrator account", required: true,
      done: has("system", "login"),
      why: "Until then the management token is the only way in.",
      to: "users", open: "Open Administrators",
    }},
    {{
      title: "Give every interface a zone", required: true,
      done: zoned > 0 && unzoned === 0,
      why: unzoned
        ? unzoned + (unzoned === 1 ? " interface has" : " interfaces have") + " no zone, so no rule covers " + (unzoned === 1 ? "it." : "them.")
        : "Rules are written between zones.",
      to: "interfaces", open: "Open Interfaces",
    }},
    {{
      title: "Translate outbound traffic", required: false,
      done: has("nat", "source"),
      why: "Needed for private addresses to reach the internet; not for a purely routed firewall.",
      to: "nat", open: "Open NAT",
    }},
    {{
      title: "Set name resolution and time", required: false,
      done: has("services", "dns") || has("services", "ntp"),
      why: "Certificates, logs and update checks depend on both.",
      to: "services:resolution", open: "Open DNS and time",
    }},
    {{
      title: "Choose where signed updates come from", required: false,
      done: has("update"),
      why: "Otherwise the appliance never learns that a fixed image exists.",
      to: "system", open: "Open System",
    }},
  ];
}}

function renderSetup() {{
  const card = $("setupcard");
  const open = setupSteps.filter((s) => !s.done);
  const required = open.filter((s) => s.required);
  // Nothing left, another member's configuration on screen, or no reading at
  // all: there is nothing true this list could say.
  card.classList.toggle("hidden", !open.length || !!target);
  if (!open.length) return;
  const done = setupSteps.length - open.length;
  $("setuptitle").textContent = required.length ? "Finish setting up" : "Recommended next steps";
  $("setupsummary").textContent = done + " of " + setupSteps.length + " done" +
    (required.length ? " · " + required.length + " needed before this appliance is ready"
                     : " · " + open.length + " recommended");
  // Open while something is needed; one line once only recommendations remain.
  if (card.dataset.required !== String(required.length > 0)) {{
    card.open = required.length > 0;
    card.dataset.required = String(required.length > 0);
  }}
  const list = $("setuplist");
  list.textContent = "";
  for (const step of setupSteps) {{
    const state = step.done ? "done" : step.required ? "needed" : "recommended";
    const row = el("li", {{ class: "step " + state }}, [
      el("span", {{ class: "mark", "aria-hidden": "true", text: step.done ? "✓" : "" }}),
      el("div", {{ class: "body" }}, [
        el("span", {{ class: "t", text: step.title }}),
        el("span", {{ class: "w", text: step.done ? "Done." : step.why }}),
      ]),
      el("span", {{ class: "pill" + (state === "needed" ? " warn" : " rest"), text: state }}),
    ]);
    if (!step.done) {{
      row.append(el("button", {{ class: "btn", type: "button", text: step.open, onclick: () => goto(step.to) }}));
    }}
    list.append(row);
  }}
}}

function renderMatches() {{
  const box = $("matches");
  box.textContent = "";
  const q = $("navsearch").value.trim().toLowerCase();
  if (q.length < 2) return;
  const hits = searchIndex.filter((e) => e.hay.includes(q)).slice(0, 12);
  if (hits.length) {{
    box.append(el("span", {{ class: "grp", text: "Matches" }}));
    for (const h of hits) {{
      box.append(el("button", {{
        class: "navitem",
        text: h.label,
        onclick: () => goto(h.view),
      }}));
    }}
  }}
  // Settings by name, whether or not this appliance has set them: the place a
  // value would go is as findable as a value that is already there.
  const settings = settingHits(q, 8);
  if (!settings.length) return;
  box.append(el("span", {{ class: "grp", text: "Settings" }}));
  for (const s of settings) {{
    const b = el("button", {{ class: "navitem setting", onclick: () => gotoSetting(s) }}, [
      el("span", {{ class: "st", text: s[0] }}),
      el("span", {{ class: "sp", text: settingPlace(s[1]) }}),
    ]);
    box.append(b);
  }}
}}


// What each view is, in one line. Kept beside the nav table rather than in the
// markup so a section and its heading cannot drift apart, and so a view added
// without a description is visibly missing one.
const ABOUT = {{
  dashboard: "Your network at a glance. Check traffic, connections and appliance status.",
  rules: "Choose which traffic may pass between your networks. Changes stay staged until you apply them.",
  flows: "Inspect allowed and blocked packets. Filter by address, rule, port or protocol.",
  zones: "The posture each zone starts from before any rule is consulted.",
  groups: "Named sets of addresses, ports and domains that rules point at.",
  nat: "Source translation on the way out, destination translation on the way in.",
  synproxy: "Which listeners have their handshake completed by the appliance.",
  interfaces: "Links, addresses and the zone each one belongs to.",
  dhcp: "Addresses handed out on each segment, and the reservations that are not.",
  qos: "Shape congested egress links; set bandwidth below the measured line rate.",
  lb: "Virtual addresses in front of backend pools.",
  routing: "Everything that decides where a packet goes next.",
  evpn: "Configure BGP endpoint discovery and the VXLAN or Geneve data plane for tenant networks.",
  "routing:ospf": "Exchange IPv4 routes with OSPFv2; choose an area and participating interfaces.",
  "routing:ospf3": "Exchange IPv6 routes using independent OSPFv3 adjacencies.",
  "routing:isis": "Exchange dual-stack routes; set a system ID and area before adding interfaces.",
  "routing:spb": "Bridge layer 2 over shortest paths (IEEE 802.1aq); set the ports and B-VIDs, then the I-SID services.",
  "routing:rip": "Configure RIP for legacy IPv4 networks, with a maximum of fifteen hops.",
  "routing:ripng": "RIP for IPv6, with the same reach and the same limits.",
  "routing:babel": "Configure routing for wireless meshes and changing link conditions.",
  "routing:bfd": "Set failure-detection timers; enable BFD on each routing peer that should use them.",
  "routing:multicast": "Configure IGMP/MLD membership and multicast forwarding between interfaces.",
  "routing:vrf": "Isolate routing tables and control route sharing between tenants.",
  "routing:filters": "Select route maps for importing and exporting each protocol's routes.",
  "routing:table": "Inspect selected routes and their next hops.",
  "routing:static": "Configure explicit next hops, interfaces and route preferences.",
  "routing:bgp": "Set the local AS, originated prefixes and neighbours; each neighbour needs a remote AS.",
  "services:resolution": "Configure DNS resolution, clock synchronisation and optional LAN time service.",
  "services:management": "Configure remote management; restrict listening services to trusted networks.",
  "services:addressing": "Configure address relays, name reflection and dynamic DNS.",
  "services:publishing": "Configure reverse proxies, broadcast relays, captive portals and port-mapping services.",
  "services:notification": "Choose destinations for failure alerts, logs and flow records.",
  history: "Review recorded measurements. Gaps indicate missing observations, not zero traffic.",
  routepolicy: "Prefix lists and route maps — what is accepted, and what is changed.",
  "routepolicy:prefix": "Build ordered prefix rules; ge and le constrain accepted prefix lengths.",
  "routepolicy:maps": "Match routes, accept or reject them, and adjust attributes before redistribution.",
  "routepolicy:pbr": "Choose routing tables by source address, interface, protocol or port.",
  wan: "Which uplink carries new connections, and what happens when one fails.",
  ipsec: "Site-to-site IKEv2 tunnels.",
  wireguard: "Site-to-site WireGuard interfaces and their peers.",
  openconnect: "Remote-access VPN accounts, and the firewall zone of the clients. Without a zone the firewall's default action holds for them.",
  pki: "Local certificate authorities.",
  certs: "Issued certificates and what they are used for.",
  ids: "Detection, and what an alert is allowed to do about it.",
  trace: "Check a packet against saved NAT, routing and firewall policy without sending traffic; runtime-learned state is excluded.",
  log: "Search refused packets in the journal and trace a selected entry against saved policy.",
  capture: "Inspect packet headers for up to 500 packets or 60 seconds; captures are not saved to disk.",
  services: "The box services: resolution, time, management access, notification.",
  system: "Identity, and where signed images come from.",
  ha: "The pair: who holds the address, and what the other box knows when it does.",
  users: "Who may manage this appliance, and with what permission.",
  config: "Every saved revision, and the way back to one.",
  stack: "The peers this appliance is managed alongside.",
  panel: "Command output.",
}};

// The rail entry an operator is standing on, whatever they clicked to get here,
// and the group it belongs to — the breadcrumb is built from the same table the
// rail is, so the path it prints is the path they walked.
function sectionPlace() {{
  const tab = currentTab(view);
  for (const g of SECTIONS) {{
    const hit = g.items.find((i) => i.v === view && (!i.tab || i.tab === tab));
    if (hit) return {{ group: g.g, item: hit }};
  }}
  return null;
}}
function sectionItem() {{
  const place = sectionPlace();
  return place ? place.item : null;
}}

function renderPageHeader() {{
  const host = $("pagehead");
  if (!host) return;
  const item = sectionItem();
  const title = item ? item.t : "";
  host.textContent = "";
  if (!title && view !== "panel") return;
  const text = el("div", {{ class: "headtext" }}, [
    el("h2", {{ text: title || (panel ? panel.t : "Output"), tabindex: "-1" }}),
  ]);
  const about = ABOUT[viewKey()] || ABOUT[view];
  if (about) text.append(el("p", {{ text: about }}));
  // A read-only view is the output of one command, and saying which is what
  // lets an operator run it themselves or quote it in a ticket.
  if (panel && panel.p) {{
    text.append(el("code", {{
      class: "cmd",
      text: "show " + panel.p.replace("/api/v1/show/", "").split("/").join(" "),
    }}));
  }}
  host.append(text);
}}

function buildNav() {{
  const nav = $("nav");
  const filter = $("navsearch").value.trim().toLowerCase();
  $("navclear").classList.toggle("hidden", !$("navsearch").value);
  nav.textContent = "";
  const key = viewKey();

  // Searching is the one time the rail lists single sections: a hit has to be
  // clickable where it was found, and making the operator first guess the
  // category it lives under would defeat the search.
  if (filter) {{
    for (const group of SECTIONS) {{
      const items = group.items.filter((i) => i.t.toLowerCase().includes(filter));
      if (!items.length) continue;
      const box = el("div", {{ class: "group" }}, [el("span", {{ class: "grp", text: group.g }})]);
      for (const item of items) {{
        const k = item.tab ? item.v + ":" + item.tab : item.v;
        const b = navButton(item.t, item.i, () => goto(k), k);
        if (k === key && !panel) b.classList.add("on");
        box.append(b);
      }}
      nav.append(box);
    }}
    for (const group of NAV) {{
      const items = group.items.filter((i) => i.t.toLowerCase().includes(filter));
      if (!items.length) continue;
      const box = el("div", {{ class: "group" }}, [el("span", {{ class: "grp", text: group.g }})]);
      for (const item of items) {{
        const b = navButton(item.t, "chart", () => {{ view = "panel"; panel = item; refresh(); }}, item.p);
        b.dataset.path = item.p;
        box.append(b);
      }}
      nav.append(box);
    }}
    if (!nav.children.length && !settingHits(filter, 1).length) {{
      nav.append(el("div", {{ class: "group" }}, [
        el("span", {{ class: "grp", text: "No section matches" }}),
        el("button", {{
          class: "navitem", text: "Clear the search",
          onclick: () => {{ $("navsearch").value = ""; buildNav(); renderMatches(); }},
        }}),
      ]));
    }}
    return;
  }}

  // Otherwise the rail is the categories and nothing else. A router's console
  // is opened to reach one area and work there; a rail that names every one of
  // sixty-nine pages at once makes the operator read the whole product before
  // they can start. The category's own pages are one strip away, in the content
  // where the work is -- so nothing is further than two clicks, and the rail
  // stays short enough to hold a system summary underneath it.
  const cfg = el("div", {{ class: "group" }}, [el("span", {{ class: "grp", text: "Workspace" }})]);
  for (const group of SECTIONS) {{
    const first = group.items[0];
    const k = first.tab ? first.v + ":" + first.tab : first.v;
    const b = navButton(group.g, group.i || "list", () => goto(k), "cat:" + group.g);
    if (group.c) b.style.setProperty("--cat", group.c);
    b.classList.add("cat");
    if (!panel && group.items.some((i) => (i.tab ? i.v + ":" + i.tab : i.v) === key)) b.classList.add("on");
    cfg.append(b);
  }}
  nav.append(cfg);

  const live = el("details", {{ class: "group nav-diagnostics", id: "navdiagnostics" }}, [el("summary", {{ text: "Diagnostics" }})]);
  live.open = !!panel;
  for (const group of NAV) {{
    const [ic] = NAVMETA[group.g] || ["chart"];
    const first = group.items[0];
    const b = navButton(group.g, ic, () => {{ view = "panel"; panel = first; refresh(); }}, "live:" + group.g);
    b.classList.add("cat");
    if (panel && group.items.some((i) => i.p === panel.p)) b.classList.add("on");
    live.append(b);
  }}
  nav.append(live);
}}

// Which category the current page belongs to, and what else is in it. The rail
// names the category; this is what turns that into the pages themselves.
function currentCategory() {{
  const key = viewKey();
  if (panel) {{
    for (const g of NAV) if (g.items.some((i) => i.p === panel.p))
      return {{ name: g.g, live: true, items: g.items.map((i) => ({{ t: i.t, go: () => {{ view = "panel"; panel = i; refresh(); }}, on: i.p === panel.p }})) }};
    return null;
  }}
  for (const g of SECTIONS) {{
    if (!g.items.some((i) => (i.tab ? i.v + ":" + i.tab : i.v) === key)) continue;
    return {{ name: g.g, colour: g.c, items: g.items.map((i) => {{
      const k = i.tab ? i.v + ":" + i.tab : i.v;
      // A page that is a pane of a divided view can say whether it already
      // carries configuration: seven protocols, and the question worth
      // answering before opening any of them is which of them is running.
      const marked = !!(i.tab && (tabMarks[i.v] || new Set()).has(i.tab));
      return {{ t: i.t, i: i.i, go: () => goto(k), on: k === key, marked }};
    }}) }};
  }}
  return null;
}}

// The one navigation inside a category: its pages, whichever of them are
// separate views and whichever are panes of a divided one. It carries the marks
// the rail cannot — an icon per page, and a dot on the ones already configured.
function renderSectionStrip() {{
  const host = $("sectionstrip");
  if (!host) return;
  host.textContent = "";
  const cat = currentCategory();
  // One page in a category needs no strip: a chooser with a single choice is
  // furniture, not navigation.
  if (!cat || cat.items.length < 2) return;
  if (cat.colour) host.style.setProperty("--cat", cat.colour);
  for (const it of cat.items) {{
    const b = el("button", {{ class: "secitem" + (it.on ? " on" : ""), onclick: it.go }});
    if (it.i) b.append(icon(it.i));
    b.append(el("span", {{ text: it.t }}));
    if (it.marked) b.append(el("span", {{ class: "live", title: "configured" }}));
    host.append(b);
  }}
}}

// One bounded, session-owned read drives BOTH member surfaces. Separate reads
// allowed a reachable peer to say Conflict in Stack and Delivered in the rail.
function refreshCluster() {{
  if (!token) return Promise.resolve();
  if (memberRead) return memberRead;
  const requestToken = token, epoch = ++memberReadEpoch;
  const controller = new AbortController();
  memberReadAbort = controller;
  const current = () => token === requestToken && memberReadEpoch === epoch && !controller.signal.aborted;
  for (const id of ["stacktable", "clusterlist"]) $(id).setAttribute("aria-busy", "true");
  const pending = (async () => {{
    try {{
      const data = await (await api("/api/v1/stack", {{ signal: controller.signal }})).json();
      if (!current()) return;
      if (!Array.isArray(data.members)) throw new Error("Member status unavailable");
      renderStackMembers(data.members);
      renderClusterMembers(data.members);
      // Revision is a separate selected-member observation; never hold up a
      // subsequent delivery refresh while a slow CLI-backed revision loads.
      refreshClusterRevision(epoch, requestToken, target);
    }} catch (error) {{
      if (current()) {{
        renderStackMembers(null, error);
        renderClusterMembers(null);
        $("clusterrev").textContent = "rev —";
      }}
    }} finally {{
      if (memberRead === pending) {{
        memberRead = null; memberReadAbort = null;
        for (const id of ["stacktable", "clusterlist"]) $(id).setAttribute("aria-busy", "false");
      }}
    }}
  }})();
  memberRead = pending;
  return pending;
}}

// The rail's cluster card is rendered from that same authoritative snapshot.
function renderClusterMembers(members) {{
  const list = $("clusterlist");
  list.textContent = "";
  if (!members) {{
    renderConfigSyncNotice("cluster-sync-note", null); return;
  }}
  for (const m of members) {{
    const isSelf = m.name === "self";
    const name = isSelf ? "" : m.name;
    const b = el("button", {{
      onclick: () => {{
        target = name; history.clear(); lastCounters = null;
        refresh();
      }},
    }});
    b.setAttribute("aria-current", String(target === name));
    b.append(
      el("span", {{ class: "dot " + (m.reachable ? "up" : "down") }}),
      el("span", {{ class: "member-name", text: m.hostname || (isSelf ? "this appliance" : m.name) }}),
      el("span", {{ class: "member-state" }}, [
        el("span", {{ class: "role", text: isSelf ? "local" : "peer" }}),
        ...(!isSelf ? [configSyncBadge(m)] : []),
      ]),
    );
    list.append(b);
  }}
  renderConfigSyncNotice("cluster-sync-note", members);
}}

async function refreshClusterRevision(epoch, requestToken, member) {{
  const current = () => memberReadEpoch === epoch && token === requestToken && target === member;
  try {{
    const revs = (await text("/api/v1/show/system/commit")).trim().split("\n");
    const first = revs.find((l) => /\d/.test(l));
    if (current()) $("clusterrev").textContent = first ? "rev " + first.trim().split(/\s+/)[0] : "rev —";
  }} catch (e) {{ if (current()) $("clusterrev").textContent = "rev —"; }}
}}

// Ask again for a permission the appliance has not yet stated (a status call
// that failed), on every navigation rather than only from the dashboard.
async function learnPermission() {{
  try {{
    const s = await (await api("/api/v1/status")).json();
    if (s.you && s.you.permission) {{
      permission = s.you.permission;
      renderWho();
    }}
  }} catch (e) {{ /* still unknown, so still offered nothing to write */ }}
}}

async function refresh() {{
  // Invalidate observations before any slower CLI-backed page request yields.
  renderLive();
  if (token && view !== "stack") refreshCluster();
  if (permission === "unknown" && view !== "dashboard") learnPermission();
  renderSectionStrip();
  renderPageHeader();
  renderTabs(view);
  const key = viewKey();
  const currentGroup = sectionPlace()?.group;
  const hadNavigation = $("navtoggle").getAttribute("aria-expanded") === "true";
  setNavigation(false);
  if (focusDestination || (hadNavigation && window.matchMedia("(max-width: 900px)").matches))
    requestAnimationFrame(() => {{
      $("pagehead").querySelector("h2")?.focus({{ preventScroll: true }});
      window.scrollTo(0, 0);
    }});
  focusDestination = false;
  const diagnostics = document.querySelector(".nav-diagnostics");
  if (panel && diagnostics) diagnostics.open = true;
  for (const b of document.querySelectorAll("aside button.navitem")) {{
    const active = b.dataset.path ? (panel && b.dataset.path === panel.p)
      : b.dataset.key?.startsWith("cat:") ? (!panel && b.dataset.key === "cat:" + currentGroup)
      : b.dataset.key?.startsWith("live:") ? (panel && NAV.some((g) => "live:" + g.g === b.dataset.key && g.items.some((i) => i.p === panel.p)))
      : (!panel && b.dataset.key === key);
    b.classList.toggle("on", !!active);
    b.setAttribute("aria-current", String(!!active));
  }}
  // The breadcrumb names the box being driven first, so a peer's read-only view
  // can never be mistaken for the appliance you are configuring.
  const place = sectionPlace();
  // When the rail entry does not name the tab — BGP has one entry and three
  // tabs — the crumb carries it, so the trail always ends where you are.
  const tab = currentTab(view);
  const tabName = (tabsOf(view) || []).find((t) => t.k === tab);
  const named = place && place.item.tab;
  $("crumb").textContent = [
    target || "this appliance",
    panel ? "show" : (place ? place.group : ""),
    panel ? panel.t : (place ? place.item.t : ""),
    panel || named || !tabName ? "" : tabName.t,
  ].filter(Boolean).join("  /  ");
  // Read off the document rather than a list kept beside it: a view added to
  // the markup and forgotten here was a section that could be reached from the
  // rail and never appeared, which is exactly what happened once.
  for (const box of document.querySelectorAll('[id^="view-"]')) {{
    box.classList.toggle("hidden", box.id !== "view-" + view);
  }}
  document.title = (panel ? panel.t : (place ? place.item.t : "Dashboard")) + " — Sentinel";
  gateWrites();
  renderLive();

  renderSetup();
  // The page's own contents list: once for the markup that is already there,
  // and again when the view has finished building what it reads from the box.
  renderPageIndex();
  const shownView = view, shownPanel = panel;
  try {{
    return await refreshView();
  }} finally {{
    if (view === shownView && panel === shownPanel) renderPageIndex();
  }}
}}

// A long page is a list of sections, and an operator looking for "Update
// channel" on the System page should not have to scroll four screens to learn
// whether it is there. The index is read off the headings the page really
// shows — never a list kept beside them — and only appears when there are
// enough of them to be worth a jump.
function renderPageIndex() {{
  const host = $("pageindex");
  host.textContent = "";
  const box = $("view-" + view);
  // Really on screen: a heading inside a closed disclosure still has a box in
  // some engines, and a link that scrolls to nothing is worse than no link.
  const onScreen = (h) => {{
    const fold = h.closest("details");
    if (fold && !fold.open) return false;
    return typeof h.checkVisibility === "function" ? h.checkVisibility() : h.getClientRects().length > 0;
  }};
  // The dashboard is a summary read top to bottom, not a form to jump around in.
  const heads = box && !panel && view !== "dashboard"
    ? [...box.querySelectorAll("h3")].filter((h) => onScreen(h) && h.textContent.trim())
    : [];
  host.classList.toggle("hidden", heads.length < 4);
  if (heads.length < 4) return;
  host.append(el("span", {{ class: "pilabel", text: "On this page" }}));
  for (const h of heads) {{
    host.append(el("a", {{
      href: "#pageindex", text: h.textContent.trim(),
      onclick: (ev) => {{
        ev.preventDefault();
        h.setAttribute("tabindex", "-1");
        h.scrollIntoView({{ block: "start" }});
        h.focus({{ preventScroll: true }});
      }},
    }}));
  }}
}}

async function refreshView() {{
  if (view === "dashboard") return refreshDashboard();
  if (view === "rules") return refreshRules();
  if (view === "zones") return refreshZones();
  if (view === "nat") return refreshNat();
  if (view === "groups") return refreshGroups();
  if (view === "synproxy") return refreshSynproxy();
  if (view === "interfaces") return refreshInterfaces();
  if (view === "lb") return refreshLb();
  if (view === "pki") return refreshPki();
  if (view === "certs") return refreshCerts();
  if (view === "ids") return refreshIds();
  if (view === "capture") return refreshCapture();
  if (view === "trace") return refreshTrace();
  if (view === "log") return refreshLog();
  if (view === "evpn") return refreshEvpn();
  if (view === "ha") return refreshHa();
  if (view === "users") return refreshUsers();
  if (view === "ipsec") return refreshIpsec();
  if (view === "routing") return refreshRouting();
  if (view === "wan") return refreshWan();
  if (view === "qos") return refreshQos();
  if (view === "openconnect") return refreshOpenconnect();
  if (view === "history") return refreshHistory();
  if (view === "routepolicy") return refreshRoutePolicy();
  if (view === "system") return refreshSystem();
  if (view === "services") return refreshServices();
  if (view === "wireguard") return refreshWireguard();
  if (view === "dhcp") return refreshDhcp();
  if (view === "config") return refreshConfig();
  if (view === "stack") return refreshStack();
  if (view === "panel" && panel) {{
    $("panel").textContent = "…";
    try {{ $("panel").textContent = (await text(panel.p)).trimEnd() || "(nothing to show)"; }}
    catch (e) {{ $("panel").textContent = explain(String(e.message || e)); }}
  }}
}}

// Who is signed in, and — when it is less than everything — what they may do.
// A read-only operator who is offered Apply learns their permission by being
// refused, which is the worst possible time to find out.
function renderWho() {{
  const name = who || "management token";
  const parts = name.split(/[^a-zA-Z0-9]+/).filter(Boolean);
  const init = ((parts[0] || "m")[0] + (parts[1] ? parts[1][0] : (parts[0] || "mt")[1] || "")).toUpperCase();
  if ($("whoname")) $("whoname").textContent = name;
  if ($("whoinit")) $("whoinit").textContent = init;
  if ($("userchip")) $("userchip").title = who ? "signed in as " + who : "signed in with the machine token";
  const readOnly = !mayWrite();
  // Everything that changes the appliance is a POST, and a read-only token is
  // refused every one of them. Saying so here beats saying it afterwards.
  for (const id of ["applystaged", "validate", "discard"]) {{
    const b = $(id);
    if (!b) continue;
    b.disabled = readOnly || (applying > 0 && id !== "discard");
    b.title = readOnly ? "This account may read the configuration, not change it" : "";
  }}
  gateWrites();
}}

function signOut(message) {{
  $("navsearch").value = "";
  $("matches").textContent = "";
  $("navclear").classList.add("hidden");
  setNavigation(false);
  stopManagement();
  memberReadEpoch++;
  memberReadAbort?.abort();
  memberRead = null; memberReadAbort = null;
  for (const id of ["stacktable", "clusterlist"]) {{
    $(id).textContent = ""; $(id).setAttribute("aria-busy", "false");
  }}
  for (const id of ["stack-sync-note", "cluster-sync-note"]) {{
    $(id).textContent = ""; $(id).classList.add("hidden");
  }}
  $("clusterrev").textContent = "rev —";
  token = "";
  who = "";
  permission = "unknown";
  // Nothing of the last session may outlive it: staged commands the next
  // operator would apply as their own, a peer they did not select, and a
  // configuration they were never shown.
  staged = [];
  reviewMasks.clear();
  stagedOpen = false;
  setupSteps = [];
  renderSetup();
  forgetForms();
  target = "";
  view = "dashboard";
  panel = null;
  lastLeaves = [];
  searchIndex = [];
  searchGeneration++;
  history.clear();
  lastCounters = null;
  lastCountersAt = 0;
  renderStaged();
  banner("");
  sessionStorage.removeItem(KEY);
  if (timer) {{ clearInterval(timer); timer = null; }}
  $("app").classList.add("hidden");
  $("login").classList.remove("hidden");
  $("loginerr").textContent = message || "";
}}

function signedIn() {{
  bootWarningsRead = false;
  renderWho();
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  buildNav();
  renderStaged();
  startManagement();
  buildSearchIndex();
  refresh();
  // Only the dashboard polls: a panel refreshing under a reader who is trying to
  // read it is a worse experience than a stale one they chose to refresh.
  timer = setInterval(() => {{ if (view === "dashboard") refreshDashboard(); }}, 5000);
}}

// Signing in as an account: the appliance checks the password and hands back
// a new session's token, which is the token everything else here uses. The
// password is never kept — not in a variable that outlives this function, not
// in storage, not anywhere.
$("loginform").onsubmit = async (e) => {{
  e.preventDefault();
  const username = $("username").value.trim();
  const password = $("password").value;
  if (!username || !password) {{
    $("loginerr").textContent = "A username and a password, please.";
    return;
  }}
  $("loginerr").textContent = "Signing in…";
  try {{
    const r = await fetch("/api/v1/login", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json" }},
      body: JSON.stringify({{ username, password, code: $("code").value.trim() }}),
    }});
    const body = await r.json().catch(() => ({{}}));
    if (!r.ok) {{
      $("loginerr").textContent = body.error || ("Sign-in failed (HTTP " + r.status + ")");
      return;
    }}
    token = body.token;
    permission = body.permission || "unknown";
    who = body.user || username;
    sessionStorage.setItem(KEY, token);
    $("password").value = "";
    $("code").value = "";
    $("loginerr").textContent = "";
    signedIn();
  }} catch (err) {{
    $("loginerr").textContent = String(err.message || err);
  }}
}};

// The way in before any account exists, and the way a peer or a script gets in.
$("tokentoggle").onclick = () => {{
  const box = $("tokenway");
  box.classList.toggle("hidden");
  $("tokentoggle").textContent = box.classList.contains("hidden")
    ? "Sign in with a token instead" : "Sign in with a username instead";
}};
$("tokenform").onsubmit = (e) => {{
  e.preventDefault();
  token = $("token").value.trim();
  if (!token) return;
  // A pasted token may be any account's: the status call says which.
  permission = "unknown";
  who = "";
  sessionStorage.setItem(KEY, token);
  $("token").value = "";
  $("loginerr").textContent = "";
  signedIn();
}};
// Signing out ends the session on the appliance too, not only in this tab: a
// token that outlived the tab would still work for whoever copied it. Best
// effort — an appliance that cannot be reached still gets the tab signed out.
$("signout").onclick = () => {{
  if (token) {{
    fetch("/api/v1/sign-out", {{
      method: "POST",
      headers: {{ Authorization: "Bearer " + token }},
    }}).catch(() => {{}});
  }}
  signOut("");
}};
// Drawers start below the header's VIEWPORT edge, not merely its own height:
// the mobile brand row sits above it until the document scrolls. Observe both
// rows and scrolling so focused fields never disappear beneath sticky chrome.
const appHeader = document.querySelector(".bar");
let headerFrame = null;
function measureHeader() {{
  if (headerFrame !== null) return;
  headerFrame = requestAnimationFrame(() => {{
    headerFrame = null;
    const edge = Math.ceil(Math.max(0, Math.min(innerHeight, appHeader.getBoundingClientRect().bottom)));
    document.documentElement.style.setProperty("--bar-h", edge + "px");
  }});
}}
const headerSize = new window.ResizeObserver(measureHeader);
headerSize.observe(appHeader);
headerSize.observe(document.querySelector(".app > aside"));
window.addEventListener("scroll", measureHeader, {{ passive: true }});
window.addEventListener("resize", measureHeader);
measureHeader();
function setNavigation(open, restoreFocus = false) {{
  $("app").dataset.navigation = open ? "open" : "closed";
  $("navtoggle").setAttribute("aria-expanded", String(open));
  $("navtoggle").textContent = open ? "Close menu" : "Menu";
  if (restoreFocus) $("navtoggle").focus();
}}
$("navtoggle").onclick = () => setNavigation($("navtoggle").getAttribute("aria-expanded") !== "true");
$("navclear").onclick = () => {{ $("navsearch").value = ""; buildNav(); renderMatches(); $("navsearch").focus(); }};
$("navsearch").oninput = () => {{ buildNav(); renderMatches(); }};
document.addEventListener("keydown", (e) => {{
  if (e.key === "Escape" && $("navtoggle").getAttribute("aria-expanded") === "true" && !document.querySelector("dialog[open]")) {{
    setNavigation(false, true); e.preventDefault();
  }}
}});

// The palette: opened from the rail hint or by Cmd/Ctrl-K anywhere, filtered as
// you type, walked with the arrows, taken with Enter, dismissed with Esc (the
// dialog's own cancel closes it, so nothing here has to catch Escape).
$("palettehint").onclick = openPalette;
$("palettehint").querySelector("kbd").textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K";
$("paletteq").oninput = () => {{ palSel = 0; renderPalette(); }};
$("paletteq").onkeydown = (e) => {{
  if (e.key === "ArrowDown") {{
    e.preventDefault();
    palSel = Math.min(palSel + 1, palItems.length - 1);
    renderPalette(); scrollPaletteSel();
  }} else if (e.key === "ArrowUp") {{
    e.preventDefault();
    palSel = Math.max(palSel - 1, 0);
    renderPalette(); scrollPaletteSel();
  }} else if (e.key === "Enter") {{
    e.preventDefault();
    runPalette(palSel);
  }}
}};
document.addEventListener("keydown", (e) => {{
  if ((e.metaKey || e.ctrlKey) && (e.key === "k" || e.key === "K")) {{
    e.preventDefault();
    $("palette").open ? closePalette() : openPalette();
  }}
}});
$("togglerule").onclick = () => {{
  const panel = $("addrulepanel");
  panel.classList.toggle("hidden");
  $("togglerule").textContent = panel.classList.contains("hidden") ? "New rule" : "Cancel";
}};
$("defaultpolicy").onchange = (e) => {{
  const v = e.target.value;
  if (!v) return;
  stage("Default policy → " + v, ["set firewall global default-action " + v]);
  e.target.value = "";
}};
$("discard").onclick = () => {{ staged = []; renderStaged(); }};
// The badge and the dock's own Review are the same doorway: they open the
// batch, so the exact commands are read before anything is applied.
const toggleStagedReview = (open) => {{
  if (!staged.length) return;
  stagedOpen = open === undefined ? !stagedOpen : open;
  renderStaged();
  if (stagedOpen) $("stagedreview").focus();
}};
$("stagedbadge").onclick = () => toggleStagedReview(true);
$("stagedreview").onclick = () => toggleStagedReview();
$("applystaged").onclick = () => applyStaged(["commit", "save"]);
// Validating sends the staged commands with no commit: the appliance checks
// every one of them and writes nothing, which is how you find out that a change
// would be refused before it touches the box.
$("validate").onclick = () => applyStaged([]);
$("refresh").onclick = () => {{ forgetForms(); refresh(); }};
$("allcounters").onchange = () => refreshDashboard();
$("groupkind").onchange = () => refreshGroups();
// Opening the details, or coming back to the tab, shows current numbers at
// once rather than up to one poll interval later.
document.querySelector(".dashboard-details").addEventListener("toggle", () => {{
  if (token && dashboardDetailsVisible()) refreshDashboard();
}});
document.addEventListener("visibilitychange", () => {{
  if (token && dashboardDetailsVisible()) refreshDashboard();
}});
$("liftall").onclick = () => clearOp("ids/blocks");
$("runtrace").onclick = async () => {{
  const btn = $("runtrace");
  btn.disabled = true;
  btn.textContent = "Tracing…";
  const q = new URLSearchParams({{
    in: $("tr-iface").value,
    proto: $("tr-proto").value,
    src: $("tr-src").value.trim(),
    dst: $("tr-dst").value.trim(),
    port: String(Number($("tr-port").value) || 0),
  }});
  try {{
    const r = await api("/api/v1/trace?" + q.toString());
    const body = await r.json();
    // A malformed question comes back as an error with a sentence in it, and
    // the sentence is the answer.
    $("traceout").textContent = r.ok ? renderTrace(body) : (body.error || JSON.stringify(body));
  }} catch (e) {{
    $("traceout").textContent = String(e.message || e);
  }}
  btn.disabled = false;
  btn.textContent = "Trace";
}};
$("runlog").onclick = async () => {{
  const btn = $("runlog");
  btn.disabled = true;
  btn.textContent = "Reading…";
  await readLog();
  btn.disabled = false;
  btn.textContent = "Read";
}};
// Filtering is done on what was already read, so typing narrows the table
// without going back to the appliance. Only the period is a new question.
$("lg-q").oninput = () => {{ if (logRead) renderLog(); }};
$("lg-verdict").onchange = () => {{ if (logRead) renderLog(); }};
$("lg-show").onchange = () => {{ if (logRead) renderLog(); }};
$("lg-window").onchange = () => readLog();
$("runcapture").onclick = async () => {{
  const btn = $("runcapture");
  // A capture takes as long as it takes; saying so beats a page that looks
  // frozen while an operator wonders whether it started.
  btn.disabled = true;
  btn.textContent = "Capturing…";
  $("capout").textContent = "Listening on " + $("cap-iface").value + "…";
  try {{
    const r = await api("/api/v1/capture", {{
      method: "POST",
      headers: {{ Authorization: "Bearer " + token, "Content-Type": "application/json" }},
      body: JSON.stringify({{
        interface: $("cap-iface").value,
        filter: $("cap-filter").value,
        packets: Number($("cap-count").value) || 50,
        seconds: Number($("cap-secs").value) || 10,
      }}),
    }});
    $("capout").textContent = (await r.text()).trimEnd();
  }} catch (e) {{
    $("capout").textContent = String(e.message || e);
  }}
  btn.disabled = false;
  btn.textContent = "Capture";
}};
$("wgtunnel").onchange = () => refreshWireguard();
$("spbattachon").onchange = () => refreshRouting();
$("pllist-pick").onchange = () => {{ $("plnew").value = ""; refreshRoutePolicy(true); }};
$("rmlist-pick").onchange = () => {{ $("rmnew").value = ""; refreshRoutePolicy(true); }};
// `oninput`, not `onchange`: a text field only fires change when it is left,
// so naming a map and reaching straight for "New rule" -- the path an operator
// actually takes -- never refreshed, and the button sat disabled with nothing
// saying why.
$("plnew").oninput = () => refreshRoutePolicy(true);
$("rmnew").oninput = () => refreshRoutePolicy(true);
$("qosiface").onchange = () => refreshQos();
$("historyres").onchange = () => refreshHistory();
$("enabledhcp").onclick = () => {{
  const iface = $("dhcpiface").value;
  if (!iface) return;
  stage("Enable DHCP on " + iface, [`set interface ${{iface}} dhcp-server enable`]);
}};
// `enable` takes no value, so it cannot come from a field the way every other
// setting does — it is a verb, and this is the button that says it.
$("enablera").onclick = () => {{
  const iface = $("raiface").value;
  if (!iface) return;
  stage("Advertise a router on " + iface,
        [`set interface ${{iface}} router-advert enable`]);
}};
$("mapiface").onchange = () => refreshDhcp();

$("cancel").onclick = () => $("editor").close();
$("resultclose").onclick = () => $("result").close();
$("applysave").onclick = () => {{
  if (!$("r-name").value.trim()) {{
    $("editorerr").textContent = "Set a rule name.";
    $("r-name").setAttribute("aria-invalid", "true");
    $("r-name").focus(); return;
  }}
  $("r-name").setAttribute("aria-invalid", "false");
  if (editing && !editing.validate()) return;
  const lines = script();
  if (!lines.length) {{ $("editorerr").textContent = "A rule needs a name and at least one setting."; return; }}
  $("editor").close();
  stage("Firewall rule " + $("r-name").value.trim(), lines);
}};
// Appearance: follow the system, or say otherwise. Three states rather than a
// switch, because "follow the system" is the honest default and a two-way
// toggle cannot express it — and the choice is a preference, not a credential,
// so it is the one thing that outlives the tab.
const THEME = "sentinel-theme";
let theme = "system";
try {{ theme = localStorage.getItem(THEME) || "system"; }} catch (e) {{}}

function applyTheme() {{
  const root = document.documentElement;
  if (theme === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", theme);
  const b = $("theme");
  if (!b) return;
  b.textContent = "";
  b.append(icon(theme === "light" ? "sun" : theme === "dark" ? "moon" : "contrast"));
  b.title = "Appearance: " + (theme === "system" ? "follow the system" : theme);
}}

$("theme").onclick = () => {{
  theme = theme === "system" ? "light" : theme === "light" ? "dark" : "system";
  try {{ localStorage.setItem(THEME, theme); }} catch (e) {{}}
  applyTheme();
}};
applyTheme();

// A reload throws away everything staged — the token survives in session
// storage, the commands do not. Asking is the difference between a mis-click
// and an afternoon.
window.addEventListener("beforeunload", (e) => {{
  if (!staged.length && !dirty.size) return;
  e.preventDefault();
  e.returnValue = "";
}});

{management_js}
spreadify();
if (token) signedIn();
</script>
</body>
</html>
"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console has a list of its own for the settings it masks. The keys of
    /// the routing protocols are on it, as they are on the one of the API.
    #[test]
    fn the_console_masks_the_keys_of_the_routing_protocols() {
        let page = page();
        let list = page.split("const SECRETS = [").nth(1).unwrap();
        let list = list.split("];").next().unwrap();
        for key in ["auth-key", "ao-key", "bfd-auth-key"] {
            assert!(crate::redact::SECRET_FIELDS.contains(&key), "{key}");
            assert!(list.contains(&format!("\"{key}\"")), "{key}: {list}");
        }
    }

    #[test]
    fn the_page_is_self_contained() {
        let html = page();
        // React contains SVG namespace and diagnostic URLs; these are constants,
        // not asset requests. Check the authored document separately.
        let (before, rest) = html.split_once("<script data-sentinel-react>").unwrap();
        let (_, after) = rest.split_once("</script>").unwrap();
        let html = format!("{before}{after}");
        // An appliance is expected to work on an isolated network: a console that
        // half-renders without the internet is worse than no console.
        for external in ["http://", "https://", "//cdn", "<link", "<script src"] {
            assert!(
                !html.contains(external),
                "the page reaches outside for {external:?}"
            );
        }
    }

    // The motion rules, as a rule rather than as a habit.
    //
    // Every line here is a thing that reads as sloppy on an appliance an
    // operator stares at all day: a transition that animates whatever happens
    // to change, an ease-in that delays the moment being watched, something
    // that pops out of nothing, a UI animation long enough to wait for. They
    // are cheap to reintroduce by copying a snippet from elsewhere, which is
    // exactly why they are pinned.
    #[test]
    fn the_console_keeps_its_motion_rules() {
        let html = page();
        let css = html
            .split_once("<style>")
            .and_then(|(_, rest)| rest.split_once("</style>"))
            .map(|(css, _)| css.to_string())
            .expect("the page has a stylesheet");

        assert!(
            !css.contains("transition: all"),
            "`transition: all` animates whatever happens to change — name the properties"
        );
        assert!(
            !css.contains("scale(0)"),
            "nothing appears from nothing: enter from scale(.95)-ish with opacity 0"
        );
        // `ease-in` alone, not `ease-in-out`: the first delays the moment the
        // user is looking at, the second is the sanctioned curve for movement.
        assert!(
            !css.replace("ease-in-out", "").contains("ease-in"),
            "`ease-in` starts slow exactly where the eye is — use ease-out"
        );
        assert!(
            css.contains("prefers-reduced-motion"),
            "reduced motion is not optional"
        );
        // Gentler, not gone: a blanket kill removes the fades that explain a
        // surface arriving along with the movement that was the problem.
        assert!(
            !css.contains("transition: none !important"),
            "reduced motion means fewer and gentler animations, not none at all"
        );
        // Every duration a person waits for, in one place, all under the mark.
        for (token, ms) in [("--dur-fast", 130u32), ("--dur-base", 200)] {
            assert!(
                css.contains(&format!("{token}: {ms}ms")),
                "{token} is no longer {ms}ms — UI motion stays under 300ms"
            );
        }
        // Curves are taken from the reference set, not approximated.
        for curve in [
            "--ease-out: cubic-bezier(0.23, 1, 0.32, 1)",
            "--ease-in-out: cubic-bezier(0.77, 0, 0.175, 1)",
        ] {
            assert!(
                css.contains(curve),
                "the motion tokens no longer hold {curve}"
            );
        }
    }

    #[test]
    fn every_panel_is_an_api_path() {
        // The page may only call endpoints the API actually serves; anything
        // else is a link that 404s in front of an operator.
        for (group, items) in PANELS {
            for (title, path) in *items {
                assert!(
                    path.starts_with("/api/v1/"),
                    "{group}/{title} points outside the API: {path}"
                );
                assert!(
                    page().contains(path),
                    "{group}/{title} is declared but never rendered into the page"
                );
            }
        }
    }

    /// The management token is the appliance's keys. `localStorage` would leave
    /// it behind on a shared machine long after the tab was closed; the theme
    /// preference is the only thing that belongs there.
    #[test]
    fn the_token_is_kept_for_the_tab_and_nothing_else_is() {
        let html = page();
        assert!(html.contains("sessionStorage.getItem(KEY)"));
        assert!(!html.contains("localStorage.getItem(KEY)"));
        assert!(!html.contains("localStorage.setItem(KEY"));
    }

    /// The console's route sources are the routing daemon's, not a subset of
    /// them. It offered three of the eight, so a configuration that
    /// redistributes kernel routes — an ordinary thing to do on a box with a
    /// default route from DHCP or from a provider — could be written in the CLI
    /// and not clicked together in the console.
    #[test]
    fn every_route_source_the_daemon_knows_can_be_ticked() {
        let html = page();
        // The list itself, not the words in it — every one of these names also
        // occurs elsewhere on the page, so a per-word search would pass on a
        // console that offers none of them.
        assert!(
            html.contains(
                r#""connected", "static", "kernel", "rip", "ospf", "isis", "babel", "bgp","#
            ),
            "the console's route sources are not the routing daemon's"
        );
        // And every protocol's own mask draws from that list rather than from a
        // hand-written subset, which is what had drifted.
        for protocol in ["bgp", "ospf", "isis", "rip", "babel"] {
            assert!(
                html.contains(&format!("redist(\"{protocol}\")")),
                "{protocol} still has its own redistribute list"
            );
        }
    }

    /// Everything the CLI can configure, the console can too. This list was
    /// found by instrumenting the page — recording what path each mask writes
    /// to — and comparing it with the grammar in `repl.rs` node by node. Ten
    /// sections had no mask at all: an operator could type them and not click
    /// them, which makes the console a partial view of the appliance rather
    /// than a way to run it.
    ///
    /// A new `set` path belongs on this list. If it has no mask, this test is
    /// where that gets noticed rather than by somebody looking for the setting.
    #[test]
    fn every_configurable_section_has_somewhere_to_click() {
        let html = page();
        for path in [
            // Sub-nodes reached through a two-word field key.
            "confederation id",
            "rpki rtr",
            "dhcp6-pool start",
            "offload ntuple",
            "set add-ext-community",
            // Sections with a mask of their own.
            "nat npt66 ",
            "pki acme",
            "protocols bgp aggregate ",
            "protocols bgp roa ",
            "protocols multicast",
            "protocols multicast interface ",
            "protocols vrf ",
            "metrics enable",
            "router-advert",
            "static-mapping ",
        ] {
            assert!(
                html.contains(path),
                "nothing in the console writes {path:?}"
            );
        }
    }

    /// Editing goes through the CLI grammar. If the console ever assembled a
    /// config document itself, this is the test that should have to change.
    #[test]
    fn changes_are_made_as_cli_commands_not_as_a_config_document() {
        let html = page();
        assert!(html.contains("/api/v1/configure"));
        // Every edit becomes `set <path> <field> <value>` — the CLI's own verb.
        assert!(html.contains("push(`set ${path} ${f[0]} ${argument}`)"));
        assert!(html.contains("firewall rule "));
        assert!(
            !html.rsplit_once("<script>").unwrap().1.contains("PUT"),
            "the console writes a whole config document instead of commands"
        );
    }

    /// A refused commit is reported in the output, not the exit status — so the
    /// console must never gate what it shows on `ok`.
    #[test]
    fn the_result_dialog_shows_output_regardless_of_status() {
        assert!(page().contains("r.output"));
    }

    /// The console is operated, not typed into. Commands are how a change
    /// reaches the appliance — which is what puts every clicked edit through the
    /// same parser, validators and refusals as a typed one — but they are never
    /// the interface. If a command box or a raw-path editor comes back, this is
    /// the test that should have to be deleted on purpose.
    #[test]
    fn the_console_offers_no_command_surface() {
        let html = page();
        assert!(!html.contains("runScript"), "a command box is back");
        assert!(!html.contains("renderPreview"), "a command preview is back");
        assert!(!html.contains("cfgtable"), "the raw path editor is back");
        // Nor a `show` box. It reads as harmless — it only reads — but it is
        // still a command line on a page whose whole claim is that you click.
        assert!(!html.contains("showcmd"), "the free-text show box is back");
        assert!(
            !html.contains("run any show command"),
            "the console invites typing a command"
        );
        assert!(!html.contains("Run configuration commands"));
        // What the pending panel shows is the change, in words.
        assert!(
            html.contains("entry.label"),
            "staged changes are not described"
        );
    }

    /// The console is meant to be the whole management surface, so a section
    /// missing here is a thing an operator has to leave the browser for. This
    /// names them; adding a section means adding it here on purpose.
    #[test]
    fn every_configurable_area_has_a_section() {
        let html = page();
        for view in [
            "view-rules",
            "view-zones",
            "view-groups",
            "view-nat",
            "view-synproxy",
            "view-interfaces",
            // Static routes and BGP are panes of the routing section now: an
            // appliance that speaks ten protocols showing each in its own
            // shape was the section reading as ten different products.
            "view-routing",
            "view-dhcp",
            "view-lb",
            "view-ipsec",
            "view-wireguard",
            "view-pki",
            "view-certs",
            "view-ids",
            "view-users",
            "view-config",
            "view-stack",
        ] {
            assert!(html.contains(view), "{view} is missing");
        }
    }

    /// A search hit is only useful if it takes you where the thing can be
    /// changed, and every section that owns settings has to be reachable that
    /// way — otherwise searching finds objects it cannot open.
    #[test]
    fn search_maps_every_owned_setting_to_a_section() {
        let html = page();
        assert!(html.contains("function sectionFor"), "no owner mapping");
        assert!(
            html.contains("buildSearchIndex"),
            "search does not read the config"
        );
        // The specific owner must win over the general one: an interface's DHCP
        // block belongs to the DHCP view, not to Interfaces.
        assert!(
            html.contains(r#"path[2] === "dhcp-server" ? "dhcp" : "interfaces""#),
            "the more specific owner does not win"
        );
        for view in [
            "\"rules\"",
            "\"zones\"",
            "\"groups\"",
            "\"nat\"",
            "\"routes\"",
            "\"bgp\"",
            "\"ha\"",
            "\"ipsec\"",
            "\"wireguard\"",
            "\"lb\"",
            "\"pki\"",
            "\"certs\"",
            "\"users\"",
        ] {
            assert!(html.contains(view), "{view} is never a search destination");
        }
        // Every top-level word of the CLI's grammar has an owner. A section
        // with none is one whose settings are found by search and then cannot
        // be opened — the console admitting it has a hole.
        for top in [
            "system",
            "firewall",
            "nat",
            "load-balancer",
            "protocols",
            "services",
            "multiwan",
            "vpn",
            "pki",
            "policy",
            "update",
        ] {
            assert!(
                html.contains(&format!("[[\"{top}\"")),
                "nothing owns `{top}`, so a hit under it opens nothing"
            );
        }
    }

    /// The trace touches nothing, so it is a GET with the question in the
    /// query — and the page says it is working, like the capture does.
    #[test]
    fn a_trace_is_a_get_that_says_it_is_working() {
        let html = page();
        assert!(html.contains(r#""/api/v1/trace?""#));
        assert!(
            html.contains("Tracing…"),
            "the page looks frozen while it asks"
        );
        assert!(html.contains(r#"id="view-trace""#));
        assert!(html.contains("rules looked at and passed over"));
    }

    /// The log is read out of the journal by the same `show` the terminal
    /// uses, and the period is one of a fixed set — a console that could ask
    /// for an arbitrary period would be handing `journalctl` a management
    /// request's own words.
    #[test]
    fn the_log_asks_for_a_period_the_appliance_already_bounds() {
        let html = page();
        assert!(html.contains(r#"id="view-log""#));
        assert!(html.contains("/api/v1/show/firewall/log/200"));
        assert!(html.contains(r#""/api/v1/show/firewall/log/since/""#));
        for window in ["15m", "1h", "6h", "24h", "7d"] {
            assert!(
                html.contains(&format!(r#"value="{window}""#)),
                "the period {window} cannot be chosen"
            );
        }
        // A line is handed to the tracer rather than to a rule name the log
        // does not carry.
        assert!(html.contains("function explainLine"));
        assert!(html.contains(r#"goto("trace")"#));
        // Reading, empty and too-much-to-draw are all said out loud.
        assert!(html.contains("Reading the journal…"));
        assert!(html.contains("Nothing was refused in this period."));
        assert!(html.contains("No refusal matches this search."));
        assert!(html.contains("const LOGMAX"));
    }

    /// A capture holds a process open for as long as it runs, so it must be a
    /// POST — a GET that does that is one a browser or a proxy will repeat —
    /// and the page must say it is running rather than look frozen.
    #[test]
    fn a_capture_is_a_post_that_reports_it_is_running() {
        let html = page();
        assert!(html.contains(r#""/api/v1/capture""#));
        assert!(html.contains(r#"method: "POST""#));
        assert!(
            html.contains("Capturing…"),
            "the page looks frozen while it runs"
        );
    }

    /// The appliance answers in a terminal's voice: a refusal is followed by
    /// the whole `set` grammar. That is right at a prompt and wrong in a
    /// console — pasting it hands an operator a manual page instead of an
    /// answer — so the reply is read for what it says about *this* change.
    #[test]
    fn the_appliances_reply_is_summarised_not_pasted() {
        let html = page();
        assert!(
            html.contains("function summarise"),
            "the reply is shown raw"
        );
        assert!(
            html.contains("unknown set path"),
            "the grammar dump is not filtered"
        );
        assert!(
            !html.contains(r#"id="resultout"></pre>"#),
            "the result is a transcript"
        );
    }

    /// An operational action is not a staged change: it has already happened by
    /// the time it returns, and offering to discard it would be a lie. It also
    /// must not pretend to a capability the CLI lacks — there is no verb to
    /// *add* a run-time block, so the console does not offer one.
    #[test]
    fn operational_actions_are_separate_from_configuration() {
        let html = page();
        assert!(html.contains("function clearOp"), "no operational path");
        assert!(html.contains("/api/v1/clear/"), "clear is not reachable");
        assert!(
            !html.contains("Block now"),
            "the console invents a block verb"
        );
    }

    /// Every configurable thing renders through one path, so a zone, a tunnel
    /// and a DHCP server read alike and cannot disagree about how a setting is
    /// written. A section that grew its own renderer is the drift this guards.
    #[test]
    fn every_section_renders_through_the_same_object_language() {
        let html = page();
        assert!(
            html.contains("function objectCard"),
            "no shared object card"
        );
        assert!(
            html.contains("function renderObjects"),
            "no shared renderer"
        );
        for list in [
            "zonelist",
            "snatlist",
            "dnatlist",
            "bgplist",
            "ipseclist",
            "wglist",
            "wgpeerlist",
            "dhcplist",
        ] {
            assert!(html.contains(list), "{list} is not rendered as objects");
        }
        // The table era is over; a leftover would be a second language.
        assert!(!html.contains("editorTable"), "a table renderer is back");
    }

    /// The console recognises a hidden list entry by the marker the appliance
    /// writes in its place; if the two drifted apart, a hidden webhook list
    /// would be rewritten from markers again and refused.
    #[test]
    fn the_console_knows_the_redaction_marker() {
        assert!(page().contains(&format!(
            "const REDACTED_MARK = \"{}\";",
            crate::redact::REDACTED
        )));
    }

    /// An emptied field has to mean "no longer set", not "leave what was there"
    /// — otherwise a setting can be added from the console but never removed.
    #[test]
    fn clearing_a_field_removes_the_setting() {
        assert!(page().contains(r#"push(`delete ${path} ${CLEARS[f[0]] || f[0]}`)"#));
    }

    /// …with the setting the appliance actually has. A rule's schedule is three
    /// leaves of one thing and the CLI has no `delete … schedule days`, so
    /// emptying the days has to remove the window — the console used to write
    /// the command that does not exist, and its refusal took the whole batch.
    #[test]
    fn a_setting_that_cannot_be_removed_alone_removes_what_it_belongs_to() {
        let html = page();
        for leaf in ["schedule days", "schedule start", "schedule end"] {
            assert!(
                html.contains(&format!("\"{leaf}\": \"schedule\"")),
                "{leaf} still stages a delete of a path the appliance does not have"
            );
        }
    }

    /// A value the console offers has to be one the appliance takes.
    ///
    /// The chips beside a community list were written from what the RFCs
    /// define, which is a longer list than what this box validates: two of the
    /// five were words it refuses at commit. An offer the appliance rejects is
    /// worse than no offer — it is the console recommending the mistake.
    #[test]
    fn every_community_offered_is_one_the_appliance_takes() {
        let html = page();
        let (_, rest) = html
            .split_once("const WELL_KNOWN_COMMUNITIES = [")
            .expect("the community chips are gone");
        let (list, _) = rest.split_once(']').expect("unterminated list");
        let offered: Vec<&str> = list
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty())
            .collect();
        assert!(!offered.is_empty(), "no communities offered at all");
        for one in offered {
            crate::config::validate_community(one).unwrap_or_else(|e| {
                panic!("the console offers {one:?}, which this box refuses: {e}")
            });
        }
    }

    /// Fields with a fixed vocabulary are chosen, not spelled. A zone typed by
    /// hand is the commonest way a rule ends up naming one that does not exist.
    #[test]
    fn bounded_fields_are_selects_over_the_real_vocabulary() {
        let html = page();
        assert!(
            html.contains("function zoneNames"),
            "zones are not enumerated"
        );
        // The rule's own vocabularies live in one table, and a field with a
        // fixed set of values carries it there rather than in the markup.
        assert!(
            html.contains(r#"["action", "Action", ["accept", "drop", "reject"]]"#),
            "action is free text"
        );
        assert!(
            html.contains(r#"const zoneOpts = ["", ...zones]"#),
            "a zone is typed rather than chosen"
        );
    }

    /// Validating without committing is the one operation that lets an operator
    /// find out whether a change would be refused before anything is touched:
    /// the staged commands run, the appliance checks every one, and no `commit`
    /// follows them so nothing is applied or written.
    #[test]
    fn staged_commands_can_be_validated_without_applying_them() {
        assert!(page().contains(r#"applyStaged([])"#));
    }

    /// The appliance's own model is a candidate configuration you commit or
    /// discard. A console whose every button committed would be a different
    /// product from the CLI beside it — and would make a mis-click a change to
    /// a live firewall rather than a line you can throw away.
    #[test]
    fn edits_stage_rather_than_apply_themselves() {
        let html = page();
        assert!(html.contains("let staged = []"), "no staged set");
        assert!(
            html.contains("function stage(label, lines)"),
            "forms do not stage"
        );
        assert!(
            html.contains(r#"applyStaged(["commit", "save"])"#),
            "nothing applies the staged commands"
        );
        // A refused commit must leave the work in place to be corrected — and
        // so must a *validate*, which applies nothing at all. Clearing on a
        // validate meant the check said "fine" and then emptied the panel.
        assert!(
            html.contains("if (committed && !refused)"),
            "staged commands clear even when nothing was applied"
        );
        assert!(
            html.contains(r#"const committed = tail.includes("commit")"#),
            "applying and validating are not told apart"
        );
    }

    /// Until the appliance says which account this is, the console offers no
    /// write control. It used to start as "read-write" and fall back to it
    /// whenever the status call failed, so a read-only account was shown every
    /// Apply, Edit and Delete exactly when the box was least able to say no
    /// gracefully. Pinned as a shape: any of these is that default returning.
    #[test]
    fn an_unknown_permission_offers_no_write_controls() {
        let html = page();
        assert!(html.contains("let permission = \"unknown\";"));
        assert!(html.contains("const mayWrite = () => permission === \"read-write\";"));
        for writable_by_default in [
            "|| \"read-write\"",
            "permission = \"read-write\"",
            "permission !== \"read-only\"",
            "permission === \"read-only\" ||",
        ] {
            assert!(
                !html.contains(writable_by_default),
                "the console treats an unknown permission as writable: {writable_by_default}"
            );
        }
        assert!(html.contains("canWrite: () => permission === \"read-write\""));
    }

    #[test]
    fn peer_settings_share_a_local_write_boundary_and_independent_delivery_state() {
        let html = page();
        assert!(html.contains("const writeBlockReason = () => !mayWrite()"));
        assert!(html.contains("const refusal = writeBlockReason();"));
        assert!(html.contains("const reason = writeBlockReason();"));
        assert!(html.contains("Peer view is read-only. Select this appliance"));
        assert!(html.contains(r#"id="write-boundary" role="status""#));
        assert!(html.contains("function configSyncState(member)"));
        assert!(html.contains("Object.hasOwn(states, member.sync)"));
        for state in ["Delivered", "Pending delivery", "Conflict", "Unknown"] {
            assert!(html.contains(&format!(r#"text: "{state}""#)));
        }
        assert!(html.contains("configSyncBadge(m)"));
        assert!(html.contains(r#"id="cluster-sync-note""#));
        assert!(html.contains("function renderStackMembers(members, failure)"));
        assert!(html.contains("function renderClusterMembers(members)"));
        assert!(html.contains("if (memberRead) return memberRead;"));
        assert!(html.contains("memberReadAbort?.abort();"));
        assert!(
            html.contains(
                "memberReadEpoch === epoch && token === requestToken && target === member"
            )
        );
    }

    #[test]
    fn update_url_validation_is_shared_and_captures_the_field_owner() {
        let html = page();
        assert!(html.contains("function isUpdateChannelUrl(key, path = fieldPath)"));
        assert!(html.contains("const updateUrl = isUpdateChannelUrl(field[0]);"));
        assert!(html.contains(
            "updateUrl && value && !(value.startsWith(\"https:\" + \"//\") || value.startsWith(\"file://\"))"
        ));
        assert!(html.contains("Use an https:\" + \"// or file:// update URL."));
        // Scheme policy supplements, rather than replaces, complete-URL and
        // associated inline validation. API/config validation stays authoritative.
        assert!(html.contains("input.type === \"url\" && value && input.validity.typeMismatch"));
        assert!(html.contains("input.setAttribute(\"aria-errormessage\", error.id)"));
    }

    /// The legacy "System details" section polls a dozen `show` endpoints. It
    /// must do so only while it is open on a visible tab: collapsed, it asks
    /// for nothing once the signed-in permission is known.
    #[test]
    fn the_collapsed_dashboard_details_are_not_polled() {
        let html = page();
        let visible = html
            .split_once("function dashboardDetailsVisible() {")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .map(|(body, _)| body)
            .expect("dashboardDetailsVisible");
        assert!(visible.contains("details.open"), "{visible}");
        assert!(
            visible.contains("document.visibilityState === \"visible\""),
            "{visible}"
        );
        let refresh = html
            .split_once("async function refreshDashboard() {")
            .map(|(_, rest)| rest)
            .expect("refreshDashboard");
        // Collapsed, only the first status read of a sign-in (who, and the
        // boot warnings) and the reads while a boot warning shows pass.
        let gate = refresh
            .find("if (!detailed && permission !== \"unknown\" && bootWarningsRead &&\n      bootwarn.classList.contains(\"hidden\")) return;")
            .expect("refreshDashboard must return early while the details are hidden");
        let first_request = refresh.find("api(").expect("status request");
        assert!(
            gate < first_request,
            "a request precedes the visibility gate"
        );
        let details_gate = refresh
            .find("if (!detailed) return;")
            .expect("the show calls must sit behind the visibility gate");
        let first_show = refresh
            .find("refreshDashboardExtras(")
            .expect("details refresh");
        assert!(details_gate < first_show);
        assert!(details_gate < refresh.find("/api/v1/show/").unwrap());
    }

    /// Every element the script reaches for by name has to be in the markup.
    ///
    /// This is the bug that has cost the console most: one `$("refresh")` for a
    /// button a redesign had removed threw at load, and everything wired *after*
    /// that line — every "New" button, the capture, the appearance toggle —
    /// silently never happened. A page whose script parses can still be dead,
    /// and `node --check` cannot see it, so the ids are checked here instead.
    #[test]
    fn every_element_the_script_reaches_for_exists() {
        let html = page();
        let ids: std::collections::HashSet<&str> = html
            .match_indices("id=\"")
            .filter_map(|(i, _)| {
                let rest = &html[i + 4..];
                rest.find('"').map(|end| &rest[..end])
            })
            .collect();
        // Only the literal lookups: `$("view-" + v)` is built at run time and is
        // covered by the view test above.
        for (i, _) in html.match_indices("$(\"") {
            let rest = &html[i + 3..];
            let Some(end) = rest.find("\")") else {
                continue;
            };
            let id = &rest[..end];
            if id.contains('"') || id.contains(' ') {
                continue;
            }
            assert!(
                ids.contains(id),
                "the script reaches for #{id}, which no element has"
            );
        }
    }

    /// Every function the script calls has to be one the script defines.
    ///
    /// `parseConfig` was called by the one function every configuration-driven
    /// view is built on, and was never written. The page parsed, the console
    /// loaded, and every mask on it showed an appliance with nothing configured
    /// — for months, on a box that was fully configured. A parser cannot see
    /// this and neither can a reviewer; a name check can.
    #[test]
    fn every_function_the_script_calls_is_defined() {
        let html = page();
        let script = html
            .rsplit_once("<script>")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .map(|(s, _)| s)
            .expect("the page has a script");

        fn ident(s: &str) -> Option<&str> {
            let end = s
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(s.len());
            (end > 0).then(|| &s[..end])
        }
        let mut defined: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for keyword in ["function ", "const ", "let ", "var "] {
            for (i, _) in script.match_indices(keyword) {
                if let Some(name) = ident(&script[i + keyword.len()..]) {
                    defined.insert(name);
                }
            }
        }
        // Arrow callback parameters are declarations too (e.g. a Promise
        // resolver). Checking only const/let/function gives false positives.
        for (at, _) in script.match_indices("=>") {
            let before = script[..at].trim_end();
            if let Some(before) = before.strip_suffix(')')
                && let Some(start) = before.rfind('(')
            {
                for parameter in before[start + 1..].split(',').map(str::trim) {
                    if ident(parameter) == Some(parameter) {
                        defined.insert(parameter);
                    }
                }
            }
        }
        // The names the browser brings. Anything else has to come from the page.
        const BUILTIN: &[&str] = &[
            "if",
            "for",
            "while",
            "switch",
            "catch",
            "return",
            "typeof",
            "new",
            "await",
            "function",
            "else",
            "do",
            "in",
            "of",
            "delete",
            "void",
            "yield",
            "throw",
            "String",
            "Number",
            "Boolean",
            "Object",
            "Array",
            "JSON",
            "Math",
            "Date",
            "Set",
            "Map",
            "Promise",
            "Error",
            "RegExp",
            "Intl",
            "fetch",
            "MutationObserver",
            "URLSearchParams",
            "encodeURIComponent",
            "decodeURIComponent",
            "setInterval",
            "setTimeout",
            "clearInterval",
            "clearTimeout",
            "isNaN",
            "parseInt",
            "parseFloat",
            "getComputedStyle",
            "requestAnimationFrame",
            "structuredClone",
            "Event",
            "URL",
            "AbortController",
            "TextDecoder",
            // Standard Encoding API, also exercised by the actual browser's
            // UTF-8 update-key file-reference validation.
            "TextEncoder",
            // Standard HTML base64 codecs; exercised by the physical PEM
            // paste/refusal/CLI round trips, not page-owned functions.
            "atob",
            "btoa",
            // Typed arrays and the crypto interface: a page that generates a
            // secret in the browser needs both, and both are as much a builtin
            // as `Array` is.
            "Uint8Array",
        ];
        for (i, _) in script.match_indices('(') {
            let before = &script[..i];
            let start = before
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .map(|p| p + 1)
                .unwrap_or(0);
            let name = &before[start..];
            if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
                continue;
            }
            // `a.b(…)` is a method on a value, not a name this page has to own.
            if start > 0 && before.as_bytes()[start - 1] == b'.' {
                continue;
            }
            if BUILTIN.contains(&name) || defined.contains(name) {
                continue;
            }
            panic!("the script calls {name}(), which nothing defines");
        }
    }

    /// The rail, the tab strips and the page headers are three views of one
    /// table, so they cannot be allowed to disagree: every destination the rail
    /// offers must have a pane to show, a mark to draw and a line explaining
    /// what it is. Each of these was a real omission at some point — a rail
    /// entry with no pane opens a blank page, and one with no description opens
    /// a page that does not say what it is for.
    #[test]
    fn every_destination_has_a_pane_a_mark_and_a_description() {
        let html = page();

        // The marks the rail and the strips draw, taken from the icon table.
        let icons: std::collections::HashSet<&str> = html
            .split_once("const ICONS = {")
            .map(|(_, rest)| rest.split_once("\n}").map(|(t, _)| t).unwrap_or(""))
            .unwrap_or("")
            .lines()
            .filter_map(|line| line.trim().split_once(':').map(|(name, _)| name.trim()))
            .collect();
        assert!(icons.contains("globe"), "the icon table did not parse");

        // Every `{ v: "…", tab: "…", t: "…", i: "…" }` the rail offers.
        for (i, _) in html.match_indices("{ v: \"") {
            let end = html[i..].find("}}").map(|e| i + e).unwrap_or(html.len());
            let entry = &html[i..end];
            let field = |key: &str| -> Option<String> {
                let at = entry.find(&format!("{key}: \""))? + key.len() + 3;
                let rest = &entry[at..];
                Some(rest[..rest.find('"')?].to_string())
            };
            let Some(view) = field("v") else { continue };
            let tab = field("tab");
            let mark = field("i").expect("a rail entry with no mark");
            assert!(
                icons.contains(mark.as_str()),
                "{view}: no such mark {mark:?}"
            );
            assert!(
                html.contains(&format!("id=\"view-{view}\"")),
                "the rail offers {view}, which has no pane"
            );
            if let Some(tab) = &tab {
                assert!(
                    html.contains(&format!("data-tab=\"{tab}\"")),
                    "the rail offers {view}/{tab}, which has no pane"
                );
            }
            let key = match &tab {
                Some(tab) => format!("{view}:{tab}"),
                None => view.clone(),
            };
            // A description is keyed either by the destination or by the view.
            assert!(
                html.contains(&format!("\"{key}\": \""))
                    || html.contains(&format!("\n  {view}: \"")),
                "{key} has no line saying what it is for"
            );
        }
    }

    /// The page has one left edge for labels and one for content. Both come
    /// from the same pair of numbers, so a section that opens the margin and a
    /// list that is pushed past it cannot drift apart.
    #[test]
    fn labels_and_content_share_one_gutter() {
        let html = page();
        for token in ["--gutter: 180px", "--gutter-gap: 28px"] {
            assert!(html.contains(token), "{token} is missing");
        }
        assert!(
            html.contains(".inset {{ margin-left: calc(var(--gutter) + var(--gutter-gap)); }}")
                || html
                    .contains(".inset { margin-left: calc(var(--gutter) + var(--gutter-gap)); }"),
            "content that follows a margin heading no longer uses the gutter"
        );
        assert!(
            html.contains("function spreadify"),
            "nothing puts the sections into the two columns"
        );
    }

    /// A list of named objects is a board with column heads, not a stack of
    /// cards. Cards degrade as they grow: twelve of them are twelve little
    /// forms to read across, and nothing above them says what the values mean.
    #[test]
    fn a_list_of_objects_is_a_board() {
        let html = page();
        assert!(
            html.contains(r#"el("table", { class: "otbl" }"#),
            "the object lists no longer render a table"
        );
        assert!(
            !html.contains(r#"el("div", { class: "rule" }"#),
            "something still renders an object as a card"
        );
        assert!(
            html.contains("function objectColumns"),
            "nothing decides what the columns of a list are"
        );
    }

    /// Allow against deny must never be a hue-matching exercise: within the
    /// denied family the difference is carried by shape, so it survives a
    /// screen nobody calibrated, a screenshot and colour blindness.
    #[test]
    fn a_denial_is_told_apart_by_shape_not_by_hue() {
        let html = page();
        assert!(
            html.contains(
                ".act.reject { color: var(--status-down); background: none; border-style: dashed; }"
            ),
            "reject is no longer a dashed outline in the deny colour"
        );
        assert!(
            html.contains("repeating-linear-gradient(180deg, var(--status-down)"),
            "the row bar for a rejection is no longer broken"
        );
    }

    /// Colour is a code with four meanings. "Configured" is not one of them —
    /// a mark that borrows the colour of "up" tells an operator something the
    /// appliance never said.
    #[test]
    fn configured_is_not_a_status() {
        let html = page();
        assert!(
            html.contains("border-radius: 50%;\n    background: var(--text-faint); flex: none;"),
            "the mark on a configured page took a signal colour again"
        );
        assert!(
            html.contains(r#"badge: (r) => ({ text: "tcp/" + r.name }),"#),
            "a badge that only says what a thing is took a signal colour again"
        );
    }

    /// A list of forty rules must not read as forty alarms.
    #[test]
    fn delete_is_quiet_until_it_is_aimed_at() {
        let html = page();
        assert!(
            html.contains("button.danger { color: var(--text-muted); }"),
            "delete is loud at rest again"
        );
        assert!(
            html.contains("button.danger:hover, button.danger:focus-visible {"),
            "delete no longer turns red when it is aimed at"
        );
    }

    /// The console wears the product's design system, and the tokens have to be
    /// *in* the page: an appliance cannot fetch a stylesheet, so a console that
    /// referenced one would render as unstyled text exactly when it is needed.
    #[test]
    fn the_design_tokens_travel_with_the_page() {
        let html = page();
        for token in [
            "--ink-900",
            "--signal-500",
            "--sentinel-500",
            "--space-4",
            "--radius-md",
        ] {
            assert!(html.contains(token), "{token} is missing from the page");
        }
        // The platform face leads and the named faces remain as fallbacks —
        // see the module header. Both are asserted so neither half of that
        // sentence can silently stop being true.
        assert!(
            html.contains("--font-sans: system-ui"),
            "the platform face no longer leads the stack"
        );
        assert!(
            html.contains("\"Space Grotesk\""),
            "the design system's face fell out of the stack entirely"
        );
    }

    /// Every graphed counter has to be one the data plane actually reports, or
    /// the dashboard shows a permanent zero and nobody can tell it apart from
    /// quiet traffic.
    #[test]
    fn graphed_counters_are_real_counter_names() {
        for (counter, label) in GRAPHS {
            assert!(
                counter
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{label}: {counter} is not a counter name"
            );
            assert!(page().contains(counter), "{counter} never reaches the page");
        }
    }
    /// One batch, one Apply. Two buttons that did the same thing under two
    /// names — "Apply" in the bar, "Apply and save" on a card — left an operator
    /// to wonder which of them persisted the change. The dock is the only place
    /// a batch is applied from, and it carries the review beside it.
    #[test]
    fn a_staged_batch_has_one_apply_and_a_review() {
        let html = page();
        assert_eq!(html.matches("id=\"applystaged\"").count(), 1);
        assert!(
            !html.contains("applystaged2"),
            "a second Apply came back beside the dock's"
        );
        for id in ["stagedcard", "stagedreview", "stagedlatest", "stagedlist"] {
            assert!(
                html.contains(&format!("id=\"{id}\"")),
                "the dock lost #{id}"
            );
        }
        assert!(
            html.contains("$(\"app\").toggleAttribute(\"data-staged\", n > 0);"),
            "the page no longer makes room for the dock"
        );
    }

    /// The review prints the commands a batch will send. A credential must not
    /// appear there in clear: the classification that masks its input field is
    /// the one that masks its line.
    #[test]
    fn the_staged_review_masks_protected_values() {
        let html = page();
        assert!(html.contains("function reviewLine(cmd) {"));
        assert!(
            html.contains("if (isSecretField(f, path) && !updateKey) {"),
            "fieldLines no longer records the protected lines it writes"
        );
        assert!(
            html.contains("text: entry.cmds.map(reviewLine).join("),
            "the review prints staged commands without masking them"
        );
        assert!(
            html.contains("reviewMasks.clear();"),
            "protected lines outlive the batch they belonged to"
        );
    }

    /// A commit's advisories reach the answer merged — one line per sentence,
    /// naming every object it is about — and after the answer itself. Printed
    /// raw they are one paragraph per rule on every apply.
    #[test]
    fn the_answer_says_each_advisory_once_after_the_verdict() {
        let html = page();
        assert!(html.contains("function advisories(notes, sent) {"));
        assert!(
            html.contains(r#"advisories(said.filter((n) => n.kind === "warn"), sent)"#),
            "the answer prints the appliance's advisories one line per object again"
        );
        assert!(
            html.contains(r#"const notes = said.filter((n) => n.kind !== "warn");"#),
            "advisories are back among the lines that say whether it went through"
        );
        assert!(
            html.contains("showResult(r, committed, refused ? await culprit() : null, sent);"),
            "the answer no longer knows which lines this batch sent"
        );
    }

    /// The settings catalogue is generated from the console's own masks and
    /// embedded as data. It has to parse, stay inside its script element, and
    /// send an operator only to pages the rail really has.
    #[test]
    fn the_settings_catalogue_points_at_real_pages() {
        let raw = include_str!("settings-index.json");
        let entries: Vec<[String; 3]> =
            serde_json::from_str(raw).expect("settings-index.json is [label, page, path] rows");
        assert!(
            entries.len() >= 300,
            "the catalogue shrank to {} entries — regenerate it",
            entries.len()
        );
        let lower = raw.to_ascii_lowercase();
        for forbidden in ["</script", "<!--", "http://", "https://"] {
            assert!(
                !lower.contains(forbidden),
                "the catalogue contains {forbidden:?}"
            );
        }
        // It is written into the page's script as a literal, so it must not
        // read as code to the guards that scan that script: no call-shaped
        // text, no arrow, no element lookup.
        let bytes = raw.as_bytes();
        for (i, _) in raw.match_indices('(') {
            assert!(
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'),
                "a catalogue label reads as a function call near byte {i}"
            );
        }
        for forbidden in ["=>", "$(\""] {
            assert!(
                !raw.contains(forbidden),
                "the catalogue contains {forbidden:?}"
            );
        }
        let html = page();
        assert!(html.contains("const SETTINGS = [\n[\""));
        for [label, place, path] in &entries {
            assert!(!label.trim().is_empty() && !path.trim().is_empty());
            let (view, tab) = place.split_once(':').unwrap_or((place.as_str(), ""));
            assert!(
                html.contains(&format!("{{ v: \"{view}\"")),
                "{label}: no rail entry opens the view {view:?}"
            );
            if !tab.is_empty() {
                assert!(
                    html.contains(&format!("tab: \"{tab}\"")),
                    "{label}: no rail entry opens the tab {tab:?}"
                );
            }
        }
    }

    /// Subscriptions belong to the Enterprise edition. The Community console
    /// must not mention them anywhere a browser receives — card, explanation,
    /// channel field, hint, placeholder or catalogue row — while the Enterprise
    /// console keeps every one of them.
    #[test]
    fn only_the_enterprise_console_mentions_subscriptions() {
        let html = page();
        // The one mention both editions keep: the key is a secret, so a key
        // typed into the command box is masked in the change dock.
        let secret = r#""macsec-key","subscription-key","enrollment-token","#;
        assert_eq!(
            html.matches(secret).count(),
            1,
            "subscription-key left SECRETS"
        );
        let lower = html.replacen(secret, "", 1).to_ascii_lowercase();
        let near = |word: &str| -> Vec<String> {
            lower
                .match_indices(word)
                .map(|(i, _)| {
                    let span = &lower.as_bytes()[i.saturating_sub(50)..(i + 50).min(lower.len())];
                    String::from_utf8_lossy(span).replace('\n', " ")
                })
                .collect()
        };
        if crate::build_info::ENTERPRISE {
            assert!(html.contains(r#"id="subshow""#));
            assert!(html.contains(r#"["subscription-key", "Subscription key"],"#));
            assert!(html.contains(r#"await showInto("subshow", "/api/v1/show/subscription");"#));
            assert!(html.contains(r#"const EDITION = "enterprise";"#));
            // Field help is escaped for the script guards: `(` is `\u0028`.
            assert!(html.contains("per-channel key + subscription)"));
        } else {
            for word in ["subscription", "entitlement", "enterprise"] {
                let hits = near(word);
                assert!(
                    hits.is_empty(),
                    "the Community console says {word:?}: {hits:#?}"
                );
            }
            assert!(html.contains(r#"const EDITION = "community";"#));
            assert!(html.contains(r#"nameHint: "community","#));
            // The plain update channel stays: URL and signing key.
            assert!(html.contains(
                r#"const UPDATE_CHANNEL = [
  ["url", "Channel URL"], ["public-key", "Signing key"],
];"#
            ));
            assert!(html.contains(r#"id="sys-update""#) && html.contains(r#"id="upchanlist""#));
        }
    }

    /// `key` and `community` are secrets in one place each, which the page has
    /// to name. A second such setting needs a decision here, in
    /// `SECRET_ONLY_UNDER` and in the redaction.
    #[test]
    fn a_key_or_a_community_is_a_secret_only_where_the_page_says_so() {
        let settings: Vec<[String; 3]> = serde_json::from_str(&catalogue_for(false)).unwrap();
        let mut named: Vec<&str> = settings
            .iter()
            .map(|[_, _, path]| path.as_str())
            .filter(|path| path.ends_with(" key") || path.ends_with(" community"))
            .collect();
        named.sort_unstable();
        assert_eq!(
            named,
            [
                "interface <name> key", // the number of a GRE tunnel
                "policy route-map to-transit rule <name> set community", // a route tag
                "protocols bgp community", // a route tag
                "services snmp community",
                "system ha-witness key",
            ]
        );
        assert!(page().contains(
            r#"const SECRET_ONLY_UNDER = { key: "system ha-witness", community: "services snmp" };"#
        ));
    }

    /// The catalogue file is the Community console's. The Enterprise one adds
    /// exactly the entitlement row, once, in label order, and stays the shape
    /// the page embeds.
    #[test]
    fn the_enterprise_catalogue_adds_only_the_entitlement() {
        let community: Vec<[String; 3]> = serde_json::from_str(&catalogue_for(false)).unwrap();
        let enterprise_raw = catalogue_for(true);
        let enterprise: Vec<[String; 3]> = serde_json::from_str(&enterprise_raw).unwrap();
        let entitlement = ENTITLEMENT_SETTING.map(String::from);
        assert!(!community.contains(&entitlement));
        assert!(
            !include_str!("settings-index.json").contains("subscription"),
            "settings-index.json was regenerated from an Enterprise console"
        );
        assert_eq!(enterprise.len(), community.len() + 1);
        assert_eq!(enterprise.iter().filter(|r| **r == entitlement).count(), 1);
        let rest: Vec<_> = enterprise
            .iter()
            .filter(|r| **r != entitlement)
            .cloned()
            .collect();
        assert_eq!(rest, community);
        let at = enterprise.iter().position(|r| *r == entitlement).unwrap();
        let label = |r: &[String; 3]| r[0].to_ascii_lowercase();
        assert!(at == 0 || label(&enterprise[at - 1]) <= label(&entitlement));
        assert!(at + 1 == enterprise.len() || label(&enterprise[at + 1]) > label(&entitlement));
        assert!(enterprise_raw.starts_with("[\n[\"") && enterprise_raw.ends_with("]\n]"));
        assert_eq!(enterprise_raw.lines().count(), enterprise.len() + 2);
    }

    /// An empty list offers the page's own creation control, pressed on the
    /// operator's behalf — never a second creation path — and its label starts
    /// with the verb the write gate recognises, so a read-only account is not
    /// offered an action it cannot take.
    #[test]
    fn an_empty_list_offers_its_own_creation_control() {
        let html = page();
        assert!(html.contains("function emptyState(o) {"));
        assert!(
            html.contains("action: o.addId && !o.unavailable ? (o.emptyAction || (\"Add \" + o.noun.toLowerCase())) : \"\","),
            "the shared list no longer derives its empty-state action"
        );
        let gate = html
            .split_once("function gateWrites() {")
            .map(|(_, rest)| rest)
            .expect("gateWrites");
        assert!(
            gate.contains("/^(edit|delete|new|add|"),
            "the write gate no longer covers Add…"
        );
        for (i, _) in html.match_indices("emptyAction: \"") {
            let label = &html[i + 14..];
            assert!(
                label.starts_with("Add "),
                "an empty-state action escapes the write gate: {}",
                &label[..label.find('"').unwrap_or(20)]
            );
        }
    }
    /// Field help is the CLI's own description of each keyword. Most fields
    /// must find one, and the page must carry them as data the script guards
    /// cannot mistake for code.
    #[test]
    fn field_help_comes_from_the_cli_grammar() {
        let help = field_help();
        let entries: Vec<[String; 3]> =
            serde_json::from_str(include_str!("settings-index.json")).unwrap();
        if std::env::var("SENTINEL_PRINT_FIELD_HELP").is_ok() {
            for (path, text) in &help {
                println!("{path} => {text}");
            }
            println!("{} of {} catalogue entries", help.len(), entries.len());
        }
        assert!(
            help.len() * 100 >= entries.len() * 60,
            "only {} of {} console fields found a CLI description",
            help.len(),
            entries.len()
        );
        assert_eq!(
            help.get("system ha priority").map(String::as_str),
            Some("election priority 1..255")
        );
        assert!(
            help.contains_key("interface * mtu"),
            "a named object's field lost its wildcard"
        );
        assert!(
            help.values()
                .all(|text| !text.ends_with("(true|false)") && !text.contains("(true|false;")),
            "a switch still spells out its two states"
        );
        let literal = script_literal(&help);
        for forbidden in ["(", "<", ">", "$", "//"] {
            assert!(
                !literal.contains(forbidden),
                "the help literal carries {forbidden:?}"
            );
        }
        let html = page();
        assert!(html.contains("const FIELD_HELP = {\""));
        assert!(
            html.contains("const help = quiet || echoesLabel(fieldHelp(field[0]), field[1])"),
            "fields no longer show the CLI description, or matrix cells stopped being quiet"
        );
    }
}
