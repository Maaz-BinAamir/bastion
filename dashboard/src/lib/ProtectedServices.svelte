<script>
  import ServiceResults from "./ServiceResults.svelte";
  let { registry, save, display, busy } = $props();
  let form = $state(),
    revision = $state();
  function edit(s) {
    revision = registry.revision;
    form = s
      ? { ...s }
      : {
          name: "",
          description: "",
          direction: "inbound",
          protocol: "tcp",
          remote: "any",
          port: 443,
          expected: "allow",
          exclusive: false,
        };
  }
  function preset(e) {
    const value = e.currentTarget.value;
    const port = { SSH: 22, HTTP: 80, HTTPS: 443, DNS: 53 }[value];
    if (!port) return;
    form.port = port;
    if (!form.name) form.name = value;
    form.protocol = value === "DNS" ? "udp" : "tcp";
  }
  async function submit(remove) {
    if (
      form.id &&
      !confirm(
        remove
          ? "Remove this protection?"
          : "Replace this protection? Changing its scope can weaken existing requirements.",
      )
    )
      return;
    const service = {
      ...form,
      exclusive:
        form.exclusive &&
        form.direction === "inbound" &&
        form.expected === "allow",
    };
    if (
      await save(remove ? "delete_protection" : "save_protection", {
        service,
        revision,
        id: form.id,
        confirm: !!form.id,
      })
    )
      form = null;
  }
</script>

<section>
  <div class="heading">
    <h2>New connection requirements</h2>
    <button class="primary" disabled={busy || !!form} onclick={() => edit()}>
      Add protection
    </button>
  </div>
  <p>
    Checks sampled firewall decisions. Saving a requirement does not open a port
    or verify service health.
  </p>
  {#if form}
    <form
      onsubmit={(e) => {
        e.preventDefault();
        submit(false);
      }}
    >
      <div class="fields">
        <label>
          Service name<input required maxlength="100" bind:value={form.name} />
        </label>
        <label>
          Preset<select onchange={preset}>
            <option>Custom</option><option>SSH</option><option>
              HTTP
            </option><option>HTTPS</option><option>DNS</option>
          </select>
        </label>
        <label>
          Requirement<select bind:value={form.expected}>
            <option value="allow">Must allow</option><option value="drop">
              Must block
            </option>
          </select>
        </label>
        <label>
          Direction<select bind:value={form.direction}>
            <option>inbound</option><option>outbound</option>
          </select>
        </label>
        <label>
          Protocol<select bind:value={form.protocol}>
            <option>tcp</option><option>udp</option>
          </select>
        </label>
        <label>
          Destination port<input
            type="number"
            min="1"
            max="65535"
            required
            bind:value={form.port}
          />
        </label>
        <label>
          {form.direction === "inbound" ? "Source" : "Destination"} IPv4 or subnet<input
            required
            placeholder="any"
            bind:value={form.remote}
          />
        </label>
        <label>
          Description<input maxlength="512" bind:value={form.description} />
        </label>
      </div>
      {#if form.direction === "inbound" && form.expected === "allow"}<label>
          <input type="checkbox" bind:checked={form.exclusive} /> Block all other
          sources
        </label>{/if}
      <div class="tools">
        <button class="primary" disabled={busy}>Save protection</button>
        <button type="button" onclick={() => (form = null)}>Cancel</button>
        {#if form.id}<button
            type="button"
            disabled={busy}
            onclick={() => submit(true)}
          >
            Delete protection
          </button>{/if}
      </div>
    </form>
  {/if}
  {#each registry.warnings as warning, i (i)}<aside>{warning}</aside>{/each}
  <ServiceResults
    rows={registry.results}
    expiry={registry.expiry}
    {display}
    {edit}
  />
</section>
