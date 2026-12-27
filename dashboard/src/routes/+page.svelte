<script>
  import "./dashboard.css";
  import ProtectedServices from "../lib/ProtectedServices.svelte";
  import ServiceResults from "../lib/ServiceResults.svelte";
  import Investigation from "../lib/Investigation.svelte";
  import RuleDraft from "../lib/RuleDraft.svelte";
  import Impact from "../lib/Impact.svelte";
  let registry = $state(),
    inspection = $state(),
    origin = $state(),
    response = $state(),
    responseId = $state(),
    interval = $state(900),
    since = $state(""),
    until = $state("");
  function selectTarget(selection) {
    if (
      draft !== pretty(status.active) &&
      !confirm(
        "Replace your current draft with a response based on the active policy?",
      )
    )
      return;
    reset(status.active);
    origin = selection;
    interval = 0;
    const local = (second) => {
      const d = new Date(second * 1000);
      return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
        .toISOString()
        .slice(0, 19);
    };
    since = local(selection.alert.at - 60);
    until = local(
      Math.min(selection.alert.at + 60, Math.floor(Date.now() / 1000)),
    );
    responseId = "response-" + Date.now();
    updateRule({
      ...selection.target,
      action: "drop",
      minutes: 60,
      first: true,
    });
    openPage("Policies");
  }
  function updateRule(fields) {
    response = fields;
    if (!doc?.rules) return;
    const { remote, port, protocol, direction, action, minutes, first } =
      fields;
    const rule = {
      id: responseId,
      name: "Alert response",
      direction,
      protocol,
      action,
    };
    if (port !== null) rule.destination = { ports: [port] };
    if (remote !== "any") {
      const side = direction === "inbound" ? "source" : "destination";
      rule[side] = { ...rule[side], addresses: [remote] };
    }
    if (minutes) rule.expires_at = Math.floor(Date.now() / 1000) + minutes * 60;
    const others = doc.rules.filter((r) => r.id !== responseId);
    edit({ ...doc, rules: first ? [rule, ...others] : [...others, rule] });
  }
  function windowArgs() {
    const end = interval
      ? Math.floor(Date.now() / 1000)
      : Date.parse(until) / 1000;
    const start = interval ? end - interval : Date.parse(since) / 1000;
    if (!Number.isInteger(start) || !Number.isInteger(end) || start > end)
      throw Error("Choose a valid start and end");
    return { start, end, origin };
  }
  import { onMount } from "svelte";
  let start = $state(),
    end = $state(),
    dataset = $state(""),
    comparison = $state();
  let auth = $state(),
    password = $state(""),
    status = $state(),
    error = $state(""),
    tab = $state("Overview"),
    draft = $state(""),
    preview = $state(),
    reason = $state(""),
    keep = $state(false),
    instant = $state(false),
    result = $state(),
    mask = $state(true),
    base = $state(""),
    offset = $state(0),
    time = $state(0),
    facts = $state(""),
    reply = $state(false),
    busy = $state(false),
    trace = $state(),
    live = $state(false);
  const pretty = (v) => JSON.stringify(v, null, 2);
  let doc = $derived.by(() => {
    try {
      return JSON.parse(draft);
    } catch {
      return null;
    }
  });
  function display(v) {
    let t = typeof v === "string" ? v : (pretty(v) ?? "");
    return mask ? t.replace(/\b(\d+\.\d+)\.\d+\.\d+\b/g, "$1.x.x") : t;
  }
  async function send(op, args = {}) {
    for (let i = 0; i < 6; i++) {
      const response = await fetch("/api/v1", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-session": auth?.session ?? "",
          "x-csrf": auth?.csrf ?? "",
        },
        body: JSON.stringify({ op, ...args }),
      });
      if (response.status === 503) {
        await new Promise((resolve) => setTimeout(resolve, 120));
        continue;
      }
      if (response.status === 401 && auth) {
        location.reload();
        throw Error("Session expired");
      }
      const v = await response.json();
      if (v.error) throw Error(v.error);
      return v;
    }
    throw Error("Service busy. Retry shortly.");
  }
  function edit(v) {
    draft = pretty(v);
    preview = null;
  }
  function reset(v) {
    origin = null;
    response = null;
    edit(v);
    base = status.version;
    reason = "";
    password = "";
  }
  let revision = 0;
  let polling = false;
  async function refresh(request) {
    const current = await send("status");
    if (request !== revision) return;
    const changed =
      !registry ||
      registry.revision !== current.revision ||
      current.version !== status?.version ||
      pretty(current.expired) !== pretty(status?.expired);
    status = current;
    if (current.storage === "healthy" && changed) {
      const next = await send("protections");
      if (request !== revision) return;
      registry = next;
      if (
        preview &&
        (preview.revision !== next.revision ||
          preview.base !== current.version ||
          preview.epoch !== current.epoch ||
          preview.next_expiry.some((t) => t && t <= time))
      )
        preview = null;
    } else if (current.storage !== "healthy") registry = null;
    if (!base) reset(status.active);
    if (status.storage !== "healthy") recent = null;
    if (tab === "Overview" && status.storage === "healthy") {
      const rows = await send("traffic");
      if (request === revision && tab === "Overview") recent = rows;
    }
  }
  async function run(op, args = {}) {
    if (busy) return;
    busy = true;
    revision++;
    error = "";
    try {
      if (op === "login") {
        auth = await send(op, { password });
        password = "";
        await refresh(revision);
      } else if (op === "logout") {
        await send(op);
        location.reload();
      } else if (op === "preview") {
        preview = null;
        keep = false;
        instant = false;
        reason = "";
        const reviewed = draft;
        const options = windowArgs();
        const report = await send(op, {
          policy: JSON.parse(reviewed),
          base,
          ...options,
        });
        if (
          reviewed === draft &&
          report.base === base &&
          (interval
            ? options.end - options.start === interval
            : pretty(options) === pretty(windowArgs()))
        )
          preview = report;
      } else if (["activate", "confirm", "rollback"].includes(op)) {
        status = await send(op, args);
        registry = null;
        reset(status.active);
        tab = "Overview";
        instant = false;
        keep = false;
      } else if (op === "save_protection" || op === "delete_protection") {
        registry = await send(op, args);
        status.revision = registry.revision;
        preview = null;
        return true;
      } else if (op === "investigate") {
        inspection = await send(op, args);
      } else if (op === "approve") {
        await send(op, args);
        preview = null;
        result = { approved: args.id };
      } else if (op === "simulate" && tab === "Traffic")
        trace = await send(op, args);
      else if (op === "compare") comparison = await send(op, args);
      else if (op === "train") {
        await send(op, args);
        offset = 0;
        result = await send("intelligence");
      } else result = await send(op, args);
    } catch (e) {
      error = e.message;
    } finally {
      password = "";
      busy = false;
    }
  }
  const pages = [
    "Overview",
    "Traffic",
    "Protected services",
    "Policies",
    "Testing lab",
    "Intelligence",
    "Responses",
    "Versions",
    "Audit",
    "Settings",
  ];
  let list = $derived(
    {
      Intelligence: "intelligence",
      Traffic: "traffic",
      Versions: "versions",
      Responses: "responses",
      Audit: "audit",
    }[tab],
  );
  function openPage(name) {
    menu = false;
    filter = "all";
    tab = name;
    trace = null;
    inspection = null;
    live = false;
    offset = 0;
    result = null;
    error = "";
    if (list) run(list);
    else if (tab === "Overview") {
      const request = ++revision;
      refresh(request).catch((e) => {
        if (request === revision) error = e.message;
      });
    }
  }
  onMount(() => {
    const t = setInterval(async () => {
      time = Math.floor(Date.now() / 1000);
      if (auth && !busy && !polling) {
        polling = true;
        const request = revision;
        try {
          await refresh(request);
          if (request === revision && live && tab === "Traffic" && !offset) {
            const events = await send("traffic");
            if (request === revision && live && tab === "Traffic")
              result = events;
          }
        } catch (e) {
          if (request === revision) error = e.message;
        } finally {
          polling = false;
        }
      }
    }, 1500);
    return () => clearInterval(t);
  });

  const icons = {
    Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    Traffic: "M2 12h5l3-9 4 18 3-9h5",
    "Protected services": "M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6",
    Responses: "M3 6h18M3 12h18M3 18h12",
    Policies: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6",
    "Testing lab": "M9 3h6 M10 3v6L4 19q-1 2 2 2h12q3 0 2-2L14 9V3 M7 14h10",
    Intelligence:
      "M12 3a9 9 0 1 0 9 9 M12 7a5 5 0 1 0 5 5 M12 12 21 3 M12 11a1 1 0 1 0 .1 0",
    Versions: "M3 4v6h6 M3 10a9 9 0 1 1 1 7 M12 7v6l4 2",
    Audit: "M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h3",
    Settings: "M3 7h4m4 0h10M3 17h10m4 0h4 M7 5h4v4H7z M13 15h4v4h-4z",
    exit: "M10 4H4v16h6 M9 12h12m-5-5 5 5-5 5",
    system: "M3 4h18v13H3z M12 17v4m-4 0h8",
    light:
      "M17 12a5 5 0 1 0-10 0 5 5 0 1 0 10 0 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
    dark: "M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z",
    menu: "M3 5h18M3 12h18M3 19h18",
    allow: "M4 12l5 5L20 6",
    drop: "M6 6l12 12M6 18 18 6",
    arrow: "M4 12h16m-6-6 6 6-6 6",
    inbound: "M5 19 19 5M5 9v10h10",
    outbound: "M5 19 19 5M9 5h10v10",
    storage: "M3 4h18v7H3z M3 13h18v7H3zM7 7h1m-1 9h1",
  };
  let theme = $state("system"),
    menu = $state(false),
    recent = $state.raw(null),
    filter = $state("all");
  function choose(value) {
    theme = value;
    document.documentElement.dataset.theme = value;
    try {
      localStorage.setItem("bastion-theme", value);
    } catch {}
  }
  onMount(() => {
    theme = document.documentElement.dataset.theme || "system";
  });
  const clock = (at) =>
    new Date(at * 1000).toLocaleTimeString([], { hour12: false });
  const date = (at) => new Date(at * 1000).toLocaleString();
  const label = (v) => String(v).replaceAll("_", " ");
  const address = (v) =>
    mask ? v?.replace(/(\d+\.\d+)\.\d+\.\d+/, "$1.x.x") : v;
  const rules = $derived(status?.active.rules ?? []);
  const distribution = $derived(
    ["allow", "drop", "disabled"].map((key) => ({
      key,
      count: rules.filter(
        (r) => (r.enabled === false ? "disabled" : r.action) === key,
      ).length,
    })),
  );
  const more = $derived(
    list === "audit"
      ? result?.records?.length === 50
      : list === "intelligence"
        ? result?.alerts?.length === 50
        : result?.length ===
          (["versions", "responses"].includes(list) ? 20 : 100),
  );
  const settingsNames = {
    seconds: "Confirmation timeout",
    retention_days: "Retention",
    max_traffic_storage_mb: "Traffic storage limit",
    fail_open: "Fail open",
  };
  const units = {
    seconds: " s",
    retention_days: " days",
    max_traffic_storage_mb: " MB",
  };
  let events = $derived(
    tab === "Overview" ? recent : Array.isArray(result) ? result : null,
  );
  let filtered = $derived(
    (events ?? []).filter(
      (e) => filter === "all" || e.decision.action === filter,
    ),
  );
  const trafficRows = $derived(
    filtered
      .slice(0, tab === "Overview" ? 5 : 100)
      .map((event) => ({
        event,
        f: event.evidence?.input,
        path: event.identity?.application?.path ?? "Unknown",
        d: event.decision,
      })),
  );
  let bins = $derived.by(() => {
    const rows = recent ?? [];
    if (!rows.length) return [];
    const last = Math.max(...rows.map((e) => e.at)),
      first = Math.min(...rows.map((e) => e.at));
    const step = Math.max(1, Math.ceil((last - first + 1) / 32));
    const from = last + 1 - 32 * step;
    return Array.from({ length: 32 }, (_, i) => {
      const at = from + i * step;
      const group = rows.filter((e) => e.at >= at && e.at < at + step);
      const allow = group.filter((e) => e.decision.action === "allow").length;
      return { at, allow, drop: group.length - allow, total: group.length };
    });
  });
  const peak = $derived(Math.max(1, ...bins.map((b) => b.total)));
</script>

<svelte:head><title>Bastion · Host firewall</title></svelte:head>
<svelte:window
  onkeydown={(e) => {
    if (e.key === "Escape") menu = false;
  }}
/>
{#snippet icon(name, size = 18)}
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linejoin="round"
    stroke-linecap="round"
    aria-hidden="true"
  >
    <path d={icons[name]} />
  </svg>
{/snippet}
{#snippet brand()}
  <div class="brand">
    <svg width="34" height="38" viewBox="0 0 34 38" aria-hidden="true">
      <path
        fill="currentColor"
        d="M2 3l7 2v6l5 1V2h6v10l5-1V5l7-2v19Q28 30 17 36 6 30 2 22z"
      /><path fill="var(--panel)" d="M9 17l5 1v9l-5-5zm16 0-5 1v9l5-5z" />
    </svg>Bastion
  </div>
{/snippet}
{#snippet themes()}
  <div class="segments" role="group" aria-label="Appearance">
    {#each ["light", "system", "dark"] as t (t)}
      <button
        aria-label={t + " theme"}
        title={t + " theme"}
        aria-pressed={theme === t}
        onclick={() => choose(t)}
      >
        {@render icon(t, 16)}
      </button>
    {/each}
  </div>
{/snippet}
{#snippet badge(action)}
  <span class={["badge", action]}>{@render icon(action, 14)}{action}</span>
{/snippet}
{#if !auth || !status}
  <div class="login">
    <div class="switch">{@render themes()}</div>
    <form
      onsubmit={(e) => {
        e.preventDefault();
        run("login");
      }}
    >
      {@render brand()}
      <h1>Sign in to Bastion</h1>
      <label>
        Administrator password<input
          type="password"
          autocomplete="current-password"
          required
          bind:value={password}
        />
      </label>
      <button class="primary" disabled={busy}>
        Sign in {@render icon("arrow")}
      </button>
      {#if error}<p role="alert">{error}</p>{/if}
    </form>
  </div>
{:else}
  <div class="shell">
    {#if menu}<button
        class="scrim"
        aria-label="Close navigation"
        onclick={() => (menu = false)}
      ></button>{/if}
    <nav class={{ menu }} aria-label="Dashboard">
      {@render brand()}
      {#each pages as name (name)}
        <button
          aria-current={tab === name ? "page" : undefined}
          disabled={busy}
          onclick={() => openPage(name)}
        >
          {@render icon(name)}{name}
        </button>
      {/each}
      <div class="account">
        <span>{@render icon("system")} Linux · IPv4 only</span>
        <button disabled={busy} onclick={() => run("logout")}>
          {@render icon("exit")}Sign out
        </button>
      </div>
    </nav>
    <main inert={menu}>
      <header>
        <button
          class="hamburger"
          aria-label="Open navigation"
          onclick={() => (menu = true)}
        >
          {@render icon("menu")}
        </button>
        <h1>{tab}</h1>
        <span class={["mode", status.settings.mode]}>
          {status.settings.mode}
        </span>
        {@render themes()}
      </header>
      <div class="content">
        {#snippet traffic()}
          <section class="traffic">
            <div class="heading">
              <h2>
                {tab === "Overview" ? "Recent traffic" : "Recorded events"}
              </h2>
              <div class="segments">
                {#each ["all", "allow", "drop"] as key (key)}<button
                    aria-pressed={filter === key}
                    onclick={() => (filter = key)}
                  >
                    {key}
                  </button>{/each}
              </div>
              {#if tab === "Overview"}<button
                  class="link"
                  disabled={busy}
                  onclick={() => openPage("Traffic")}
                >
                  View all {@render icon("arrow", 15)}
                </button>{/if}
            </div>
            <div class="record captions">
              <span>Time</span><span>Application</span><span>
                Remote address
              </span><span>Protocol</span><span>Dst port</span><span>
                Verdict
              </span><span>Matched rule</span>
            </div>
            {#each trafficRows as { event, f, path, d }, i (event.at + "-" + event.seq + "-" + i)}
              <details>
                <summary class="record">
                  <span>{clock(event.at)}</span><b title={path}>
                    {path.split("/").pop()}
                  </b><span>
                    {@render icon(event.direction, 15)}{address(
                      event.direction === "inbound" ? f?.src : f?.dst,
                    ) ?? "—"}
                  </span>
                  <span>{f?.protocol?.toUpperCase() ?? "—"}</span><span>
                    {f?.protocol === "icmp" ? "—" : (f?.dport ?? "—")}
                  </span>
                  <div>
                    {@render badge(d.action)}{#if d.action !== d.applied}<small>
                        Applied {d.applied}
                      </small>{/if}
                  </div>
                  <span>{d.rule ?? label(d.reason)}</span>
                </summary>
                <div class="expanded">
                  <p>
                    {date(event.at)} · {event.direction} · Applied {d.applied}
                  </p>
                  {#if event.evidence && tab === "Traffic"}<button
                      disabled={busy}
                      onclick={() => run("simulate", event.evidence)}
                    >
                      Trace against active policy
                    </button>{/if}
                  <pre>{display(event)}</pre>
                </div>
              </details>
            {:else}<p class="empty">
                {events
                  ? filter === "all"
                    ? "No recorded traffic"
                    : "No matching events"
                  : "Traffic unavailable"}
              </p>{/each}
          </section>
        {/snippet}

        {#if status.pending}<aside>
            Provisional activation · {Math.max(
              0,
              status.pending.deadline - (time || Math.floor(Date.now() / 1000)),
            )} s left
            <button
              disabled={busy}
              onclick={() => run("confirm", { id: status.pending.id })}
            >
              Confirm
            </button><button
              disabled={busy}
              onclick={() => run("rollback", { id: status.pending.id })}
            >
              Roll back
            </button>
          </aside>{/if}
        {#if error}<p role="alert">{error}</p>{/if}
        {#if status.storage !== "healthy"}<aside>{status.storage}</aside>{/if}

        {#if status.expired?.length}<aside>
            Expired rules · {status.expired.join(", ")}
          </aside>{/if}
        {#if status.lost || status.unwritten || status.overruns}<aside>
            Lost events {status.lost} · Unwritten {status.unwritten} · Overruns {status.overruns}
          </aside>{/if}
        {#if tab === "Overview"}
          <div class="overview">
            <section class="activity">
              <div class="heading">
                <h2>Network activity</h2>
                <span>Latest 100 events</span>
              </div>
              <div class="metrics">
                {#each ["all", "allow", "drop"] as key (key)}
                  <div>
                    <span>
                      <i class={key}></i>{{
                        all: "Recorded",
                        allow: "Allowed",
                        drop: "Dropped",
                      }[key]}
                    </span><strong>
                      {recent?.filter(
                        (e) => key === "all" || e.decision.action === key,
                      ).length ?? "—"}
                    </strong>
                  </div>
                {/each}
              </div>
              {#if bins.length}
                <div class="plot">
                  {#each bins as b (b.at)}
                    <div
                      title={clock(b.at) +
                        " · " +
                        b.allow +
                        " allow · " +
                        b.drop +
                        " drop"}
                    >
                      <i class="drop" style:height={(100 * b.drop) / peak + "%"}
                      ></i><i
                        class="allow"
                        style:height={(100 * b.allow) / peak + "%"}
                      ></i>
                    </div>
                  {/each}
                </div>
                <div class="heading">
                  <span>{clock(bins[0].at)}</span><span>
                    {clock(recent[0].at)}
                  </span>
                </div>
              {:else}
                <div class="quiet">
                  <svg
                    width="190"
                    height="72"
                    viewBox="0 0 190 72"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.6"
                    aria-hidden="true"
                  >
                    <path
                      d="M6 36h58m62 0h58M28 13h19l12 13h15m42 0h15l12-13h19M28 59h19l12-13h15m42 0h15l12 13h19"
                      opacity=".45"
                      stroke-dasharray="4 3"
                    />
                    {#each [[6, 36], [28, 13], [28, 59], [184, 36], [162, 13], [162, 59]] as p (p.join())}<circle
                        cx={p[0]}
                        cy={p[1]}
                        r="3"
                      />{/each}
                    <circle
                      cx="95"
                      cy="36"
                      r="28"
                      fill="var(--tint)"
                      stroke="var(--line)"
                    /><path
                      d="M80 36h8l4-10 6 20 4-10h8"
                      stroke-width="2.4"
                      stroke-linejoin="round"
                    />
                  </svg>
                  {status.settings.mode === "offline"
                    ? "Packet capture is offline"
                    : recent
                      ? "No events recorded"
                      : "Waiting for traffic data"}
                </div>
              {/if}
            </section>
            <section class="policy">
              <div class="heading">
                <h2>Active policy</h2>
                <button
                  class="link"
                  disabled={busy}
                  onclick={() => openPage("Policies")}
                >
                  Review {@render icon("arrow", 15)}
                </button>
              </div>
              <h3>{status.active.name}</h3>
              <div class="ringrow">
                <div class="ring">
                  <svg viewBox="0 0 100 100" aria-hidden="true">
                    <circle
                      cx="50"
                      cy="50"
                      r="43"
                      fill="none"
                      stroke="var(--line)"
                      stroke-width="9"
                    />
                    {#each distribution as part, i (part.key)}
                      {#if part.count}
                        <circle
                          class={part.key}
                          cx="50"
                          cy="50"
                          r="43"
                          fill="none"
                          stroke="currentColor"
                          stroke-width="9"
                          pathLength="100"
                          stroke-dasharray={(part.count * 100) / rules.length +
                            " 100"}
                          stroke-dashoffset={(-100 *
                            distribution
                              .slice(0, i)
                              .reduce((n, d) => n + d.count, 0)) /
                            rules.length}
                        />
                      {/if}
                    {/each}
                  </svg>
                  <div><strong>{rules.length}</strong>Rules</div>
                </div>
                <div class="legend">
                  {#each distribution as part (part.key)}<div>
                      <i class={part.key}></i>{part.key}<b>{part.count}</b>
                    </div>{/each}
                </div>
              </div>
              <div class="defaults">
                {#each ["inbound", "outbound"] as key (key)}<div>
                    {@render icon(key, 16)}{key} default {@render badge(
                      status.active.defaults[key],
                    )}
                  </div>{/each}
              </div>
            </section>
          </div>
          <section class="health">
            {#each [["Tracked", status.tracked], ["Lost events", status.lost], ["Unwritten", status.unwritten], ["Overruns", status.overruns], ["Storage", status.storage === "healthy" ? "Healthy" : "Degraded"]] as item (item[0])}
              <div>{item[0]}<b>{item[1] ?? "—"}</b></div>{/each}
          </section>
          {#if registry}<section>
              <div class="heading">
                <h2>Protected services</h2>
                <button onclick={() => openPage("Protected services")}>
                  Manage protections
                </button>
              </div>
              <p>
                {registry.results.filter((r) => r.status === "Passing").length} of
                {registry.results.length} passing · revision {registry.revision}
              </p>
              <ServiceResults
                rows={registry.results.filter((r) => r.status !== "Passing")}
                expiry={registry.expiry}
                {display}
                compact
              />
            </section>{/if}
          {@render traffic()}
          <details>
            <summary>Policy details · {status.outcome}</summary>
            <p>Active</p>
            <code>{status.version}</code>
            <p>Last confirmed</p>
            <code>{status.confirmed}</code>
          </details>
        {:else if tab === "Protected services"}
          {#if registry}<ProtectedServices
              {registry}
              save={run}
              {display}
              {busy}
            />{/if}
        {:else if tab === "Policies"}
          {#if origin}<RuleDraft
              {origin}
              {response}
              update={updateRule}
              cancel={() => reset(status.active)}
              ready={!!doc?.rules}
            />{/if}
          <section>
            <div class="heading">
              <h2>Policy draft</h2>
              <button onclick={() => reset(status.active)}>Load active</button>
            </div>
            <div class="fields">
              {#if doc?.defaults && Array.isArray(doc.rules)}
                {#each ["inbound", "outbound"] as key (key)}<label>
                    {key} default
                    <select
                      value={doc.defaults[key]}
                      onchange={(e) =>
                        edit({
                          ...doc,
                          defaults: {
                            ...doc.defaults,
                            [key]: e.currentTarget.value,
                          },
                        })}
                    >
                      <option>allow</option><option>drop</option>
                    </select>
                  </label>{/each}
              {/if}
            </div>
            {#if Array.isArray(doc?.rules)}{#each doc.rules as r, i (i)}<div
                  class="rule"
                >
                  <button
                    onclick={() =>
                      edit({
                        ...doc,
                        rules: doc.rules.map((x, j) =>
                          i === j ? { ...x, enabled: x?.enabled === false } : x,
                        ),
                      })}
                  >
                    {r?.enabled === false ? "Enable" : "Disable"}
                  </button>
                  <b>{r?.id}</b><span>{r?.direction ?? "Any"}</span><span>
                    {r?.protocol?.toUpperCase?.() ?? "Any"}
                  </span>{@render badge(
                    r?.action,
                  )}{#if r?.application_group || Array.isArray(r?.applications)}<small>
                      {r?.application_group ??
                        r.applications.map((a) => a?.path).join(", ")}
                    </small>{/if}
                </div>{/each}
            {/if}
            <details open={!origin}>
              <summary>Policy JSON</summary><textarea
                aria-label="Policy JSON"
                bind:value={draft}
                oninput={() => (preview = null)}
                spellcheck="false"></textarea>
            </details>
            <div class="fields">
              <label>
                Impact window<select
                  bind:value={interval}
                  onchange={() => (preview = null)}
                >
                  <option value={300}>Last 5 minutes</option><option
                    value={900}
                  >
                    Last 15 minutes
                  </option><option value={3600}>Last hour</option><option
                    value={86400}
                  >
                    Last 24 hours
                  </option><option value={0}>Custom interval</option>
                </select>
              </label>
              {#if !interval}<label>
                  From<input
                    type="datetime-local"
                    bind:value={since}
                    onchange={() => (preview = null)}
                  />
                </label><label>
                  Until<input
                    type="datetime-local"
                    bind:value={until}
                    onchange={() => (preview = null)}
                  />
                </label>{/if}
            </div>
            <button
              class="primary"
              disabled={busy}
              onclick={() => run("preview")}
            >
              Save and preview
            </button>
          </section>
          {#if preview}<section>
              <h2>Review changes</h2>
              <code>{preview.version}</code>
              <aside>
                {preview.risks.join(" · ") || "No risk trigger detected"} · {preview.tracked}
                tracked connections
              </aside>
              <p>
                {preview.tests.regressions} regressions · Assertions {preview
                  .analysis.assertions.status} · {preview.history}
              </p>
              {#each preview.tests.results.filter((t) => !t.pass) as failed (failed.id)}
                <aside>
                  Approved test {failed.id.slice(0, 10)} expected {failed.expected}.
                  The draft returns {failed.actual.action} via {failed.actual
                    .rule ?? failed.actual.reason}.
                </aside>
              {/each}
              <ServiceResults
                rows={preview.services}
                expiry={preview.expiry}
                {display}
              />
              <Impact sample={preview.sample} {display} />
              {#if !preview.tests.results.length}<aside>
                  No approved regression tests.
                </aside>{/if}
              {#if !preview.analysis.complete_grid || !preview.tests.coverage.grid_complete}<aside>
                  Incomplete analysis. Simplify the policy before activation.
                </aside>{/if}
              <details>
                <summary>Findings, differences and test coverage</summary>
                <pre>{display(preview)}</pre>
              </details>
              {#if preview.analysis.assertions.status === "failed"}<input
                  placeholder="Override justification"
                  bind:value={reason}
                /><input
                  type="password"
                  placeholder="Reauthenticate"
                  bind:value={password}
                />{/if}
              {#if !preview.next_expiry.some(Boolean)}<label>
                  <input type="checkbox" bind:checked={keep} /> Preserve connections
                </label>{/if}
              {#if !preview.risks.length}<label>
                  <input type="checkbox" bind:checked={instant} /> Skip provisional
                  period
                </label>{/if}
              <button
                class="primary"
                disabled={busy ||
                  !!status.pending ||
                  preview.base !== status.version ||
                  preview.epoch !== status.epoch ||
                  preview.revision !== status.revision ||
                  !preview.analysis.complete_grid ||
                  !preview.tests.coverage.grid_complete ||
                  !!preview.tests.regressions}
                onclick={() =>
                  run("activate", {
                    id: preview.id,
                    approve: true,
                    reason,
                    password,
                    preserve: keep && !preview.next_expiry.some(Boolean),
                    immediate: instant && !preview.risks.length,
                  })}
              >
                Approve and activate
              </button>
            </section>{/if}
        {:else if tab === "Settings"}<section>
            <h2>Privacy</h2>
            <label>
              <input type="checkbox" bind:checked={mask} /> Mask IPv4 in reports and
              traffic
            </label>
          </section>
          <section>
            <h2>Startup configuration</h2>
            <p>{status.scope}</p>
            {#each Object.entries(status.settings) as [key, value] (key)}
              {#if value && typeof value === "object"}
                <details>
                  <summary>
                    {key === "tracking" ? "Connection tracking" : label(key)}
                  </summary>
                  {#each Object.entries(value) as [name, amount] (name)}
                    <div class="setting">
                      <span>
                        {label(name.replace(/_seconds$/, " timeout"))}
                      </span><b>
                        {amount}{name.endsWith("_seconds") ? " s" : ""}
                      </b>
                    </div>
                  {/each}
                </details>
              {:else}
                <div class="setting">
                  <span>{settingsNames[key] ?? label(key)}</span><b>
                    {value === null
                      ? "None"
                      : typeof value === "boolean"
                        ? value
                          ? "On"
                          : "Off"
                        : value}{units[key] ?? ""}
                  </b>
                </div>
              {/if}{/each}
          </section>
        {:else}
          {#if list}<div class="tools">
              <button disabled={busy} onclick={() => run(list, { offset })}>
                Refresh
              </button><button
                disabled={busy || !offset}
                onclick={() => {
                  offset = 0;
                  run(list);
                }}
              >
                Latest
              </button><button
                disabled={busy || !more}
                onclick={() => {
                  live = false;
                  offset +=
                    list === "traffic"
                      ? 100
                      : ["versions", "responses"].includes(list)
                        ? 20
                        : 50;
                  run(list, { offset });
                }}
              >
                Older
              </button>
              {#if tab === "Traffic"}<label>
                  <input
                    type="checkbox"
                    bind:checked={live}
                    disabled={offset !== 0}
                  />Live updates
                </label>{/if}
            </div>
          {:else}<section>
              <h2>Policy tests</h2>
              {#if preview}<p>
                  Draft review · {preview.tests.regressions} regressions
                </p>
                <ServiceResults
                  rows={preview.services}
                  expiry={preview.expiry}
                  {display}
                /><Impact sample={preview.sample} {display} />
              {:else if registry}<p>
                  Active requirements · Preview a draft in Policies to compare
                  impact.
                </p>
                <ServiceResults
                  rows={registry.results}
                  expiry={registry.expiry}
                  {display}
                />{/if}
              <button
                disabled={!doc}
                onclick={() => {
                  offset = 0;
                  run("suggest", { policy: doc });
                }}
              >
                Suggest tests
              </button><button
                onclick={() =>
                  run("coverage", {
                    version: preview?.version ?? status.version,
                  })}
              >
                Coverage
              </button>
              <details>
                <summary>Simulate against active policy</summary><textarea
                  aria-label="Facts JSON"
                  bind:value={facts}></textarea><label>
                  <input type="checkbox" bind:checked={reply} /> Reply
                </label><button
                  onclick={() => {
                    try {
                      run("simulate", { input: JSON.parse(facts), reply });
                    } catch (e) {
                      error = e.message;
                    }
                  }}
                >
                  Simulate
                </button>
              </details>
            </section>{/if}{#if tab === "Traffic"}
            {#if trace}<details open>
                <summary>Current policy evaluation at recorded state</summary>
                <pre>{display(trace)}</pre>
              </details>{/if}
            {@render traffic()}
          {:else if tab === "Responses" && Array.isArray(result)}
            {#each result as review (review.id)}
              <section>
                <div class="heading">
                  <h2>
                    {review.sample.origin
                      ? display(review.sample.origin.alert.scope)
                      : "Policy review"}
                  </h2>
                  <b>{review.outcome}</b>
                </div>
                <p>
                  {date(review.at)} · {review.base.slice(0, 10)} → {review.version.slice(
                    0,
                    10,
                  )} · protection revision {review.revision}
                </p>
                {#if review.activation?.reason}<aside>
                    Override · {review.activation.reason}
                  </aside>{/if}
                <details>
                  <summary>Review evidence and deployment</summary>
                  <button
                    onclick={async () => {
                      try {
                        const v = await send("snapshot", {
                          version: review.version,
                        });
                        if (
                          draft !== pretty(status.active) &&
                          !confirm("Replace your current draft?")
                        )
                          return;
                        reset(v.policy);
                        openPage("Policies");
                      } catch (e) {
                        error = e.message;
                      }
                    }}
                  >
                    Load reviewed draft
                  </button>
                  <ServiceResults rows={review.services} {display} /><Impact
                    sample={review.sample}
                    {display}
                  />
                  <pre>{display(review)}</pre>
                </details>
              </section>{:else}<p>No reviews recorded.</p>{/each}
          {:else if tab === "Intelligence"}
            {#if inspection}<Investigation
                data={inspection}
                {display}
                select={selectTarget}
              />{/if}
            <section>
              <h2>Recent alerts</h2>
              <p>Advisory only · packets per active second</p>
              {#each result?.alerts?.flat() ?? [] as alert, i (i)}
                <details>
                  <summary>
                    {display(alert.scope)} · {alert.packets_this_second} packets ·
                    expected
                    {alert.expected.toFixed(1)}
                  </summary>{alert.reason}
                  <button onclick={() => run("investigate", { alert })}>
                    Investigate
                  </button>
                  <pre>{display(alert)}</pre>
                </details>
              {:else}<p>No alerts on this page.</p>{/each}
            </section>
            <section>
              <h2>Trusted profiles</h2>
              {#each result?.profiles ?? [] as p (p.scope)}
                <details>
                  <summary>
                    {display(p.scope)} · alert at {p.alert_at} packets
                  </summary>
                  <pre>{display(p)}</pre>
                </details>
              {:else}<p>No approved observations yet.</p>{/each}
            </section>
            <section>
              <h2>Train detector</h2>
              <p>
                Review traffic first. Select at least 8 completed active seconds
                and up to 4,096 events.
              </p>
              <div class="fields">
                <label>
                  Start (Unix seconds)<input type="number" bind:value={start} />
                </label>
                <label>
                  End (inclusive)<input type="number" bind:value={end} />
                </label>
                <button
                  disabled={busy || !start || !end}
                  onclick={() => run("train", { approve: true, start, end })}
                >
                  Trust interval and train
                </button>
              </div>
            </section>
            <details>
              <summary>
                Compare statistical detection and Isolation Forest
              </summary>
              Paste a chronological JSON array with at, packets and anomaly for each
              second. The oldest 60% train the models, 20% tune thresholds and 20%
              measure performance.
              <textarea aria-label="Labeled observations" bind:value={dataset}
              ></textarea>
              <button
                disabled={busy}
                onclick={() => {
                  try {
                    run("compare", { dataset: JSON.parse(dataset) });
                  } catch (e) {
                    error = e.message;
                  }
                }}
              >
                Compare detectors
              </button>
              {#if comparison}<pre>{display(comparison)}</pre>{/if}
            </details>
          {:else if tab === "Audit" && result?.records}
            <details>
              <summary>Verified through record {result.verified}</summary><code>
                {result.checkpoint}
              </code>
            </details>
            <section class="records">
              {#each result.records as entry (entry.seq)}
                <details>
                  <summary>
                    <span class="audit">
                      <span>#{entry.seq}</span><span>
                        {date(entry.at)}
                      </span><span>{entry.actor}</span><b>
                        {entry.event.intent ??
                          entry.event.state?.outcome ??
                          "approved"}{entry.event.audit_gap
                          ? " · Audit gap"
                          : ""}
                      </b>
                    </span>
                  </summary>
                  <pre>{display(entry)}</pre>
                </details>
              {:else}<p>No records on this page.</p>{/each}
            </section>
          {:else if tab === "Versions" && Array.isArray(result)}
            <section>
              <h2>Compare snapshots</h2>
              <p>
                Load a version as a draft and select Save and preview to compare
                firewall decisions against the active policy and current
                protections.
              </p>
            </section>
            {#each result as item (item.version)}
              <section>
                <div class="heading">
                  <h2>{item.policy.name}</h2>
                  <button
                    onclick={() => {
                      reset(item.policy);
                      openPage("Policies");
                    }}
                  >
                    Load draft
                  </button>
                </div>
                <details>
                  <summary>
                    {date(item.at)} · {item.version.slice(0, 12)}
                  </summary><code>{item.version}</code>
                </details>
              </section>{:else}<p class="empty">
                No saved versions on this page.
              </p>{/each}
          {:else if result?.suggestions}<section class="records">
              <div class="tools">
                <button
                  disabled={offset === 0}
                  onclick={() => {
                    offset = Math.max(0, offset - 50);
                    run("suggest", { policy: doc, offset });
                  }}
                >
                  Previous
                </button><button
                  disabled={result.suggestions.length < 50}
                  onclick={() => {
                    offset += 50;
                    run("suggest", { policy: doc, offset });
                  }}
                >
                  Next
                </button>
              </div>
              {#each result.suggestions as test (test.id)}<details>
                  <summary>
                    <span class="test">
                      {test.review.input.direction}
                      <b>{test.review.input.protocol.toUpperCase()}</b>
                      {#if test.review.input.protocol !== "icmp"}Port {test
                          .review.input.dport}{/if}
                      {@render badge(test.review.proposed)}
                    </span>
                  </summary>
                  {#each registry?.results ?? [] as row (row.service.id)}
                    {#if Object.keys(test.review.sources.assertions ?? {}).some( (id) => id.startsWith("service-" + row.service.id + "-") )}<p>
                        Protection · {row.service.name}
                      </p>{/if}
                  {/each}
                  <pre>{display(test)}</pre>
                  {#each ["allow", "drop"] as expected (expected)}<button
                      onclick={() => run("approve", { id: test.id, expected })}
                    >
                      Approve {expected}
                    </button>{/each}
                </details>{:else}<p>No suggested tests on this page.</p>{/each}
            </section>
          {:else if result}<section>
              <h2>
                {result.approved
                  ? "Test approved"
                  : result.decision
                    ? "Simulation"
                    : "Coverage"}
              </h2>
              {#each Object.entries(result) as [key, value] (key)}
                {#if value && typeof value === "object"}<details>
                    <summary>
                      {label(key)}
                      {Array.isArray(value) ? "(" + value.length + ")" : ""}
                    </summary>
                    <pre>{display(value)}</pre>
                  </details>{:else}<div class="setting">
                    {label(key)}<b>{display(value)}</b>
                  </div>{/if}{/each}
            </section>{/if}
        {/if}
      </div>
    </main>
  </div>{/if}
