<script>
  let { sample, display } = $props();
</script>

<h2>Recorded traffic impact</h2>
<p>
  {new Date(sample.start * 1000).toLocaleString()} – {new Date(
    sample.end * 1000,
  ).toLocaleString()}
</p>
<div class="totals">
  <span>Evaluated<b>{sample.evaluated}</b></span><span>
    Allow → Drop<b>{sample.blocked}</b>
  </span><span>Drop → Allow<b>{sample.opened}</b></span>
  {#if sample.origin}<span>Targeted changes<b>{sample.targeted}</b></span><span>
      Other changes<b>{sample.other}</b>
    </span>{/if}
</div>
{#if sample.origin}<p>
    Original target · {display(sample.origin.target.remote)}
    {sample.origin.target.protocol}
    {sample.origin.target.port} · {display(sample.origin.alert.scope)}
  </p>{/if}
{#if !sample.evaluated}<aside>
    No usable traffic evidence for this interval.
  </aside>{/if}
{#if sample.truncated || sample.partial || sample.missing || sample.lost || sample.overruns}
  <aside>
    Coverage may be incomplete. {sample.truncated
      ? "Newest observations only."
      : ""}
    {sample.partial ? "Window exceeds available history." : ""}
    {sample.missing} unusable · {sample.lost} lost and {sample.overruns} overruns
    since startup.
  </aside>
{/if}
<small>
  Up to {sample.limit} observations or 8 MiB · recorded state only · up to 100 examples
</small>
{#each Object.entries(sample.breakdown) as [key, count] (key)}<p>
    {key} · {count}
  </p>{/each}

<style>
  .totals {
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
  }
  .totals b {
    display: block;
    font-size: 22px;
    color: var(--accent);
  }
</style>
