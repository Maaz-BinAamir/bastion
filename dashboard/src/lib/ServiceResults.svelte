<script>
  let { rows, expiry, display, compact = false, edit = null } = $props();
</script>

{#each rows as { service: s, ...row } (s.id)}
  <article>
    <div class="heading">
      <b>{s.name}</b>
      <strong
        class={{
          broken: row.status === "Conflict",
          ok: row.status === "Passing",
        }}
      >
        {row.before && row.before !== row.status
          ? row.before + " → "
          : ""}{row.status}
      </strong>
      {#if edit}<button onclick={() => edit(s)}>Edit</button>{/if}
    </div>
    <p>
      Must {s.expected === "drop" ? "block" : "allow"} · {s.direction}
      {s.protocol.toUpperCase()}
      {s.port} · {display(s.remote)}
      {s.exclusive ? "only · block all other sources" : ""}
    </p>
    {#if s.description}<small>{s.description}</small>{/if}
    {#if row.failure}
      <aside>
        Expected {row.failure.expected}, got {row.failure.example.decision
          .action} from {row.failure.example.decision.rule ??
          row.failure.example.decision.reason}. Remote address {display(
          s.direction === "inbound"
            ? row.failure.example.facts.src
            : row.failure.example.facts.dst,
        )}.
      </aside>
    {:else if row.status === "Inconclusive"}<aside>
        The analysis limit was reached. Simplify the draft before activation.
      </aside>{/if}
  </article>
{:else}{#if !compact}<p>No protected services defined.</p>{/if}{/each}
{#if expiry}
  <aside>
    Next expiry · {new Date(expiry.at * 1000).toLocaleString()} · {expiry.rules.join(
      ", ",
    )}
    {#each expiry.results as next (next.service.id)}
      {#if next.status !== "Passing"}<div>
          {next.service.name} after expiration · {next.status}
        </div>{/if}
    {/each}
  </aside>
{/if}

<style>
  article {
    border-top: 1px solid var(--line);
    padding: 14px 0;
  }
  article p {
    margin: 4px 0;
    color: var(--muted);
  }
  article strong {
    font-size: 14px;
    line-height: 1.35;
    padding: 4px 10px;
    border-radius: 6px;
    background: var(--bg);
    color: var(--amber);
  }
  article strong.ok {
    color: var(--green);
  }
  article strong.broken {
    color: var(--red);
  }
</style>
