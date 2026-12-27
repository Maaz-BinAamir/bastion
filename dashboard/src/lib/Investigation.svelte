<script>
  let { data, display, select } = $props();
  let peak = $derived(Math.max(0, ...Object.values(data.timeline)));
  const points = $derived(
    Array.from({ length: data.window.end - data.window.start + 1 }, (_, i) => {
      const at = data.window.start + i;
      return { at, count: data.timeline[at] ?? 0 };
    }),
  );
</script>

<section>
  <div class="heading">
    <h2>Investigate {display(data.alert.scope)}</h2>
    <small>{new Date(data.alert.at * 1000).toLocaleString()}</small>
  </div>
  <p>
    Packets per second · {new Date(
      data.window.start * 1000,
    ).toLocaleTimeString()} – {new Date(
      data.window.end * 1000,
    ).toLocaleTimeString()}
  </p>
  <div class="plot">
    {#each points as { at, count } (at)}
      <span
        title={new Date(at * 1000).toLocaleTimeString() + " · " + count}
        style:height={(count ? Math.max(2, (count / peak) * 100) : 0) + "%"}
        style:background={at === data.alert.at ? "var(--red)" : "var(--chart)"}
      ></span>
    {/each}
  </div>
  <small>
    Peak {peak} · alert second in red · {data.window.group_count} groups, showing
    up to 100
  </small>
  {#if data.window.partial || data.window.missing || !data.window.alert_retained}<aside>
      Incomplete evidence · {data.window.missing} unusable records. {data.window
        .truncated
        ? "Window truncated."
        : ""}
      {data.window.alert_retained
        ? ""
        : "The triggering record is unavailable."}
    </aside>{/if}
  {#each data.groups as { target: t, ...group }, i (i)}
    <article>
      <div class="heading">
        <b>
          {display(t.remote)} · {t.direction}
          {t.protocol.toUpperCase()}
          {t.port}
        </b>
        <button
          disabled={!data.window.alert_retained ||
            t.protocol === "icmp" ||
            !t.port}
          onclick={() => select({ alert: data.alert, target: t })}
        >
          Create rule
        </button>
      </div>
      <small>
        {group.allow} allowed · {group.drop} dropped · {group.unknown} unknown · {group.rule ??
          "No named rule"}
        {group.application?.path ?? ""}
      </small>
    </article>
  {:else}<p>No usable observations retained for this alert.</p>{/each}
</section>

<style>
  .plot {
    display: flex;
    align-items: end;
    height: 96px;
    gap: 1px;
    margin: 10px 0;
    background: var(--bg);
  }
  .plot span {
    flex: 1;
  }
  article {
    border-top: 1px solid var(--line);
    padding: 12px 0;
  }
</style>
