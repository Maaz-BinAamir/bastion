<script>
  let { result, busy, display, run } = $props();
  let start = $state();
  let end = $state();
  let review = $state();
  let password = $state("");
  let validWindow = $derived(
    Number.isInteger(start) && Number.isInteger(end) && start <= end,
  );
  let ready = $derived(validWindow && !busy);

  async function reviewBaseline(scope) {
    review = await run("review_baseline", { scope, start, end });
    password = "";
  }

  async function refreshBaseline() {
    const { scope, id, proposed } = review;
    const approved = await run("refresh_baseline", {
      scope,
      id,
      start: proposed.start,
      end: proposed.end,
      password,
      approve: true,
    });
    password = "";
    if (approved) review = null;
  }

  function time(at) {
    return new Date(at * 1000).toLocaleString();
  }
</script>

{#snippet alertDetails(alert)}
  <details>
    <summary>
      {display(alert.scope)} · {alert.packets_this_second} packets · expected
      {alert.expected.toFixed(1)}
    </summary>
    <p>{time(alert.at)} · {alert.reason}</p>
    <button onclick={() => run("investigate", { alert })}>Investigate</button>
    <pre>{display(alert)}</pre>
  </details>
{/snippet}

<section>
  <h2>Recent alerts</h2>
  <p>Advisory only · packets per active second</p>
  {#if result?.alert_groups_partial}
    <p>Groups cover the newest 1,024 traffic records with alerts.</p>
  {/if}
  {#each result?.alert_groups ?? [] as group (JSON.stringify(group.id))}
    {#if group.alerts.length === 1}
      {@render alertDetails(group.alerts[0])}
    {:else}
      <details>
        <summary>
          {display(group.alerts[0].scope)} · {group.alerts.length} alerts ·
          {time(group.first)} to {time(group.last)}
        </summary>
        {#each group.alerts as alert (alert.at)}
          {@render alertDetails(alert)}
        {/each}
      </details>
    {/if}
  {:else}
    <p>No alerts on this page.</p>
  {/each}
</section>
<section>
  <h2>Trusted profiles</h2>
  <p>
    Review traffic before choosing a trusted training interval. Use at least 8
    completed active seconds and up to 4,096 retained events.
  </p>
  <div class="fields">
    <label>
      Start (Unix seconds)<input type="number" bind:value={start} />
    </label>
    <label>End (inclusive)<input type="number" bind:value={end} /></label>
    <button
      disabled={!ready}
      onclick={() => run("train", { approve: true, start, end })}
    >
      Trust interval and train new profiles
    </button>
  </div>
  {#each result?.profiles ?? [] as profile (profile.scope)}
    <details>
      <summary>
        {display(profile.scope)} · alert at {profile.alert_at} packets
        {#if profile.baseline_deviation}
          · Baseline deviation{/if}
      </summary>
      {#if profile.baseline_deviation}
        <aside>
          Sustained {profile.baseline_deviation.higher
            ? "increase"
            : "decrease"} in packet rate detected at {time(
            profile.baseline_deviation.at,
          )}. Review the traffic before approving a new baseline.
        </aside>
      {/if}
      <div class="fields">
        <label>
          Sensitivity (standard deviations)
          <select
            value={profile.sensitivity}
            disabled={busy}
            onchange={async (event) => {
              const select = event.currentTarget;
              const saved = await run("set_sensitivity", {
                scope: profile.scope,
                sensitivity: Number(select.value),
              });
              if (!saved) select.value = String(profile.sensitivity);
            }}
          >
            {#each [2, 3, 4, 5] as sensitivity (sensitivity)}
              <option value={sensitivity}>{sensitivity}</option>
            {/each}
          </select>
        </label>
        <button disabled={!ready} onclick={() => reviewBaseline(profile.scope)}>
          Review baseline refresh
        </button>
      </div>
      <pre>{display(profile)}</pre>
    </details>
  {:else}
    <p>No approved observations yet.</p>
  {/each}
  {#if review}
    <section>
      <h3>Baseline review for {display(review.scope)}</h3>
      <p>
        {time(review.proposed.start)} to {time(review.proposed.end)} ·
        {review.proposed.active_seconds} of {review.observed_active_seconds} active
        seconds retained
      </p>
      <p>
        Mean packets per active second {review.current.mean.toFixed(1)} → {review.proposed.mean.toFixed(
          1,
        )} · alert threshold {review.current.alert_at} → {review.proposed
          .alert_at}
      </p>
      <form
        onsubmit={(event) => {
          event.preventDefault();
          refreshBaseline();
        }}
      >
        <div class="fields">
          <label>
            Administrator password<input
              type="password"
              bind:value={password}
              autocomplete="current-password"
              required
            />
          </label>
          <button disabled={busy || !password}>Approve trusted baseline</button>
          <button
            type="button"
            onclick={() => {
              review = null;
              password = "";
            }}
          >
            Cancel
          </button>
        </div>
      </form>
    </section>
  {/if}
</section>
